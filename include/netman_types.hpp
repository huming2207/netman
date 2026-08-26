#pragma once

#include <cstdint>
#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_event_base.h"
#include "esp_netif.h"

namespace netman
{

    using interface_id_t = uint8_t;
    using service_id_t = esp_event_base_t;
    using domain_id_t = esp_event_base_t;

    constexpr interface_id_t invalid_interface_id = 0xff;
    constexpr size_t interface_name_max = 16;

    // Interface state events reported by thin driver adapters.
    enum class interface_event_t : uint8_t {
        none = 0,
        link_up,
        link_down,
        ipv4_ready,
        ipv4_lost,
        ipv6_ready,
        ipv6_lost,
        op_done,
        op_failed,
        health_ok,
        health_failed,
        admin_up,
        admin_down,
    };

    // Human-readable reason for status/log queries.
    enum class reason_t : uint8_t {
        none = 0,
        link_up,
        link_down,
        ipv4_ready,
        ipv4_lost,
        ipv6_ready,
        ipv6_lost,
        admin_up,
        admin_down,
        recover_started,
        recover_ok,
        recover_failed,
        health_ok,
        health_failed,
        failover,
        failback,
        selection,
        offline,
        resync,
        user_request,
        service_connected,
        service_disconnected,
        service_error,
        service_path_success,
    };

    // Failure classification used by native protocol client callbacks.
    enum class failure_class_t : uint8_t {
        none = 0,
        hard_interface,
        ambiguous,
        path_positive_service_failure,
        permanent_config,
        local_resource,
    };

    // Events published by the manager to the application.
    enum class netman_event_type_t : uint8_t {
        network_online,
        network_offline,
        route_changing,
        route_changed,
    };

    // Small POD event passed to the application callback.
    struct netman_event_t {
        netman_event_type_t type = netman_event_type_t::network_offline;
        interface_id_t old_interface_id = invalid_interface_id;
        interface_id_t new_interface_id = invalid_interface_id;
        reason_t reason = reason_t::none;
        uint32_t route_generation = 0;
        bool online = false;
    };

    using netman_event_callback_t = void (*)(void *context, const netman_event_t &event);

    // Static manager configuration. Callback context must outlive the manager.
    // The task stack is fixed by CONFIG_NETMAN_TASK_STACK_SIZE.
    struct netman_config_t {
        int task_priority = CONFIG_NETMAN_TASK_PRIORITY;
        netman_event_callback_t on_event = nullptr;
        void *on_event_context = nullptr;
    };

    // Optional bounded operations an adapter can provide. Callbacks must
    // return quickly and must never block on long driver work.
    struct interface_ops_t {
        esp_err_t (*recover)(void *context) = nullptr;
        esp_err_t (*admin_up)(void *context) = nullptr;
        esp_err_t (*admin_down)(void *context) = nullptr;
    };

    // Static description of one managed esp_netif interface.
    struct interface_desc_t {
        esp_netif_t *netif = nullptr;
        const char *name = "";
        const char *if_name = nullptr;
        int priority = 0;
        bool enabled = true;
        bool ipv4_capable = true;
        bool ipv6_capable = true;
    };

    // Optional static descriptor for a native MQTT/WS/HTTP client observer.
    struct service_observer_desc_t {
        service_id_t service_id = nullptr;
        domain_id_t domain_id = nullptr;
        const char *name = "";
        bool enabled = true;
    };

    // Read-only per-interface snapshot.
    struct interface_status_t {
        interface_id_t id = invalid_interface_id;
        bool registered = false;
        bool admin_enabled = false;
        bool link_up = false;
        bool ipv4_ready = false;
        bool ipv6_ready = false;
        bool eligible = false;
        bool selected = false;
        uint8_t health = 0;
        int priority = 0;
        uint16_t failure_streak = 0;
        uint16_t recover_count = 0;
        uint32_t generation = 0;
        bool operation_in_progress = false;
        reason_t last_reason = reason_t::none;
        int64_t last_change_us = 0;
        int64_t operation_deadline_us = 0;
        int64_t last_path_success_us = 0;
        char if_name[interface_name_max] = {0};
    };

    // Read-only per-service snapshot.
    struct service_status_t {
        service_id_t service_id = nullptr;
        domain_id_t domain_id = nullptr;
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

    // Full manager snapshot returned by get_status(). Registered entries are
    // packed into [0, count); interface_status_t::id keeps the slot identity.
    struct status_snapshot_t {
        bool started = false;
        bool online = false;
        interface_id_t active_interface_id = invalid_interface_id;
        uint32_t route_generation = 0;
        uint16_t queue_overflow_count = 0;
        uint8_t interface_count = 0;
        uint8_t service_count = 0;
        interface_status_t interfaces[CONFIG_NETMAN_MAX_INTERFACES];
#if CONFIG_NETMAN_MAX_SERVICE_OBSERVERS > 0
        service_status_t services[CONFIG_NETMAN_MAX_SERVICE_OBSERVERS];
#else
        service_status_t services[1];
#endif
    };

} // namespace netman
