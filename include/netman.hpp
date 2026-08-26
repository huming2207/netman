#pragma once

#include <cstddef>
#include <cstdint>

#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "netman_types.hpp"

namespace netman
{

    class net_manager
    {
    public:
        static net_manager &instance() noexcept;

        net_manager(const net_manager &) = delete;
        net_manager &operator=(const net_manager &) = delete;

        // Heap allocation happens only during init()/deinit().
        esp_err_t init(const netman_config_t &config) noexcept;
        esp_err_t deinit() noexcept;
        esp_err_t start() noexcept;
        esp_err_t stop(uint32_t timeout_ms) noexcept;

        esp_err_t register_interface(const interface_desc_t &desc, const interface_ops_t &ops, void *context, interface_id_t &out_id) noexcept;
        esp_err_t unregister_interface(interface_id_t id) noexcept;
        esp_err_t set_interface_enabled(interface_id_t id, bool enabled) noexcept;
        esp_err_t set_interface_priority(interface_id_t id, int priority) noexcept;

        esp_err_t register_service_observer(const service_observer_desc_t &desc) noexcept;
        esp_err_t unregister_service_observer(service_id_t service_id) noexcept;

        // Driver adapters report interface state changes with this API.
        // The generation argument is only checked for op_done/op_failed.
        esp_err_t report_interface(interface_id_t id, uint32_t generation, interface_event_t event, reason_t reason) noexcept;
        esp_err_t handle_connect(service_id_t service_id, domain_id_t domain_id, uint32_t route_generation) noexcept;
        esp_err_t handle_path_success(service_id_t service_id, domain_id_t domain_id, uint32_t route_generation) noexcept;
        esp_err_t handle_disconnect(
            service_id_t service_id, domain_id_t domain_id, failure_class_t failure_class, reason_t reason, uint32_t route_generation
        ) noexcept;
        esp_err_t handle_client_error(
            service_id_t service_id, domain_id_t domain_id, failure_class_t failure_class, reason_t reason, uint32_t route_generation
        ) noexcept;

        esp_err_t get_status(status_snapshot_t &out) const noexcept;
        bool is_online() const noexcept;
        uint32_t route_generation() const noexcept;
        esp_err_t force_recover_interface(interface_id_t id) noexcept;

    private:
        static constexpr const char *k_tag = "netman";
        static constexpr size_t k_max_interfaces = CONFIG_NETMAN_MAX_INTERFACES;
        static constexpr size_t k_max_services = (CONFIG_NETMAN_MAX_SERVICE_OBSERVERS > 0) ? CONFIG_NETMAN_MAX_SERVICE_OBSERVERS : 1;
        static constexpr size_t k_event_queue_len = CONFIG_NETMAN_EVENT_QUEUE_LEN;
        static constexpr int64_t k_us_per_ms = 1000;

        enum class event_source_t : uint8_t {
            none = 0,
            interface = 1,
            service = 2,
            core = 3,
        };

        enum class service_event_t : uint8_t {
            connected = 0,
            disconnected,
            error,
            path_success,
        };

        enum class core_event_t : uint8_t {
            shutdown = 0,
            recover_request,
        };

        enum notification_bits_t : uint32_t {
            notify_start = 1U << 0,
            notify_queue = 1U << 1,
            notify_timer_due = 1U << 2,
            notify_resync = 1U << 3,
        };

        struct event_t {
            event_source_t source = event_source_t::none;
            uint8_t type = 0;
            interface_id_t id = invalid_interface_id;
            uint8_t reason = 0;
            uint8_t failure_class = 0;
            uint8_t flags = 0;
            uint16_t value = 0;
            uint32_t generation = 0;
            uint32_t route_generation = 0;
        };

        static_assert(sizeof(event_t) <= 24, "netman event must stay small");

        struct interface_slot_t {
            interface_desc_t desc;
            interface_ops_t ops;
            void *context = nullptr;
            bool registered = false;
            bool admin_enabled = false;
            bool link_up = false;
            bool ipv4_ready = false;
            bool ipv6_ready = false;
            bool op_in_progress = false;
            uint8_t health = 0;
            uint16_t failure_streak = 0;
            uint16_t recover_count = 0;
            uint32_t generation = 0;
            reason_t last_reason = reason_t::none;
            int64_t last_change_us = 0;
            int64_t eligible_since_us = 0;
            int64_t selected_since_us = 0;
            int64_t quarantine_until_us = 0;
            int64_t retry_at_us = 0;
            int64_t operation_deadline_us = 0;
            int64_t last_path_success_us = 0;
            char if_name[interface_name_max] = {0};
        };

        struct service_slot_t {
            service_observer_desc_t desc;
            bool registered = false;
            bool enabled = false;
            bool connected = false;
            uint16_t connect_count = 0;
            uint16_t disconnect_count = 0;
            uint16_t error_count = 0;
            failure_class_t last_failure_class = failure_class_t::none;
            reason_t last_reason = reason_t::none;
            uint32_t route_generation = 0;
            int64_t last_path_success_us = 0;
        };

        net_manager() noexcept = default;

        static void task_main_stub(void *arg) noexcept;
        static void timer_callback_stub(void *arg) noexcept;

        static int64_t now_us();
        static bool is_eligible(const interface_slot_t &slot, int64_t now);
        static int slot_priority(const interface_slot_t &slot);
        static interface_id_t select_best_interface(const interface_slot_t *slots, size_t count, int64_t now);
        static bool has_global_ipv6(esp_netif_t *netif);
        static void update_slot_from_netif(interface_slot_t &slot);

        bool begin_submission();
        void end_submission();
        bool enqueue_event_unchecked(const event_t &event, TickType_t wait_ticks);
        bool enqueue_event(const event_t &event, TickType_t wait_ticks);
        bool enqueue_interface_event(interface_id_t id, uint32_t generation, interface_event_t event, reason_t reason);
        esp_err_t enqueue_service_event(
            service_id_t service_id, service_event_t event, domain_id_t domain_id, failure_class_t failure_class, reason_t reason,
            uint32_t route_generation
        );
        void publish_event(netman_event_type_t type, interface_id_t old_id, interface_id_t new_id, reason_t reason);
        void set_default_netif_fallback();
        void switch_to(interface_id_t target, reason_t reason);
        void note_interface_failure(interface_id_t id);
        void request_recover(interface_id_t id);
        void handle_recovery_deadlines();
        void handle_resync();
        void schedule_deadline();
        void update_snapshot();
        void handle_interface_event(const event_t &event);
        void handle_service_event(const event_t &event);
        void reconcile();
        void process_event(const event_t &event, bool &stop_requested);
        void task_main();
        uint8_t find_service_index(service_id_t service_id) const;
        uint16_t get_queue_overflow_count();
        bool take_resync_required();

        netman_config_t config_;
        bool initialized_ = false;
        bool started_ = false;
        bool timer_active_ = false;
        bool accepting_events_ = false;
        bool resync_required_ = false;
        int64_t timer_deadline_us_ = 0;
        uint32_t route_generation_ = 0;
        interface_id_t active_interface_id_ = invalid_interface_id;
        uint16_t queue_overflow_count_ = 0;
        uint8_t interface_count_ = 0;
        uint8_t service_count_ = 0;
        uint32_t submission_count_ = 0;

        QueueHandle_t queue_ = nullptr;
        TaskHandle_t task_ = nullptr;
        StaticTask_t task_storage_;
        alignas(16) StackType_t task_stack_[CONFIG_NETMAN_TASK_STACK_SIZE];
        esp_timer_handle_t timer_ = nullptr;
        SemaphoreHandle_t status_mutex_ = nullptr;
        SemaphoreHandle_t stopped_sem_ = nullptr;

        portMUX_TYPE overflow_lock_ = portMUX_INITIALIZER_UNLOCKED;

        interface_slot_t interfaces_[k_max_interfaces];
        service_slot_t services_[k_max_services];
        status_snapshot_t cached_status_;
    };

} // namespace netman
