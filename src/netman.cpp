#include "netman.hpp"

#include <cinttypes>
#include <climits>
#include <cstdio>
#include <cstring>

#include "esp_log.h"

namespace netman
{

    net_manager &net_manager::instance() noexcept
    {
        static net_manager instance;
        return instance;
    }

    int64_t net_manager::now_us()
    {
        return esp_timer_get_time();
    }

    bool net_manager::is_eligible(const interface_slot_t &slot, int64_t now)
    {
        if (!slot.registered || !slot.admin_enabled || !slot.link_up || slot.quarantine_until_us > now) {
            return false;
        }

        const bool ipv4_ok = slot.desc.ipv4_capable && slot.ipv4_ready;
        const bool ipv6_ok = slot.desc.ipv6_capable && slot.ipv6_ready;
        return ipv4_ok || ipv6_ok;
    }

    int net_manager::slot_priority(const interface_slot_t &slot)
    {
        return slot.desc.priority;
    }

    interface_id_t net_manager::select_best_interface(const interface_slot_t *slots, size_t count, int64_t now)
    {
        interface_id_t best = invalid_interface_id;
        int best_priority = INT_MIN;

        for (size_t i = 0; i < count; ++i) {
            const interface_slot_t &slot = slots[i];
            if (!is_eligible(slot, now)) {
                continue;
            }

            const int priority = slot_priority(slot);
            if (best == invalid_interface_id || priority > best_priority || (priority == best_priority && static_cast<interface_id_t>(i) < best)) {
                best = static_cast<interface_id_t>(i);
                best_priority = priority;
            }
        }

        return best;
    }

    bool net_manager::has_global_ipv6(esp_netif_t *netif)
    {
        esp_ip6_addr_t addr;
        std::memset(&addr, 0, sizeof(addr));
        if (esp_netif_get_ip6_global(netif, &addr) != ESP_OK) {
            return false;
        }

        for (size_t i = 0; i < sizeof(addr.addr) / sizeof(addr.addr[0]); ++i) {
            if (addr.addr[i] != 0) {
                return true;
            }
        }
        return false;
    }

    void net_manager::update_slot_from_netif(interface_slot_t &slot)
    {
        if (slot.desc.netif == nullptr) {
            return;
        }

        slot.link_up = esp_netif_is_netif_up(slot.desc.netif);

        esp_netif_ip_info_t ip_info;
        std::memset(&ip_info, 0, sizeof(ip_info));
        slot.ipv4_ready = false;
        if (esp_netif_get_ip_info(slot.desc.netif, &ip_info) == ESP_OK && ip_info.ip.addr != 0) {
            slot.ipv4_ready = true;
        }

        slot.ipv6_ready = has_global_ipv6(slot.desc.netif);
    }

    uint16_t net_manager::get_queue_overflow_count()
    {
        portENTER_CRITICAL(&overflow_lock_);
        const uint16_t count = queue_overflow_count_;
        portEXIT_CRITICAL(&overflow_lock_);
        return count;
    }

    bool net_manager::take_resync_required()
    {
        portENTER_CRITICAL(&overflow_lock_);
        const bool required = resync_required_;
        resync_required_ = false;
        portEXIT_CRITICAL(&overflow_lock_);
        return required;
    }

    bool net_manager::begin_submission()
    {
        __atomic_add_fetch(&submission_count_, 1U, __ATOMIC_ACQ_REL);
        if (__atomic_load_n(&accepting_events_, __ATOMIC_ACQUIRE)) {
            return true;
        }

        __atomic_sub_fetch(&submission_count_, 1U, __ATOMIC_ACQ_REL);
        return false;
    }

    void net_manager::end_submission()
    {
        __atomic_sub_fetch(&submission_count_, 1U, __ATOMIC_ACQ_REL);
    }

    bool net_manager::enqueue_event_unchecked(const event_t &event, TickType_t wait_ticks)
    {
        if (queue_ == nullptr) {
            return false;
        }

        if (xQueueSend(queue_, &event, wait_ticks) == pdTRUE) {
            if (task_ != nullptr) {
                xTaskNotify(task_, notify_queue, eSetBits);
            }
            return true;
        }

        // Never drop events silently from zero-wait report paths.
        // Flag a resync so the manager can rebuild its slot snapshots.
        if (wait_ticks == 0) {
            portENTER_CRITICAL(&overflow_lock_);
            if (queue_overflow_count_ < UINT16_MAX) {
                queue_overflow_count_++;
            }
            resync_required_ = true;
            portEXIT_CRITICAL(&overflow_lock_);
            if (task_ != nullptr) {
                xTaskNotify(task_, notify_resync, eSetBits);
            }
        }

        return false;
    }

    bool net_manager::enqueue_event(const event_t &event, TickType_t wait_ticks)
    {
        if (!begin_submission()) {
            return false;
        }
        const bool queued = enqueue_event_unchecked(event, wait_ticks);
        end_submission();
        return queued;
    }

    bool net_manager::enqueue_interface_event(interface_id_t id, uint32_t generation, interface_event_t event, reason_t reason)
    {
        event_t e;
        e.source = event_source_t::interface;
        e.type = static_cast<uint8_t>(event);
        e.id = id;
        e.reason = static_cast<uint8_t>(reason);
        e.generation = generation;
        return enqueue_event(e, 0);
    }

    esp_err_t net_manager::enqueue_service_event(
        service_id_t service_id, service_event_t event, domain_id_t domain_id, failure_class_t failure_class, reason_t reason,
        uint32_t route_generation
    )
    {
        if (!begin_submission()) {
            return ESP_ERR_INVALID_STATE;
        }

        const uint8_t service_index = find_service_index(service_id);
        if (service_index == 0xff) {
            end_submission();
            return ESP_ERR_NOT_FOUND;
        }
        if (services_[service_index].desc.domain_id != domain_id) {
            end_submission();
            return ESP_ERR_INVALID_ARG;
        }

        event_t e;
        e.source = event_source_t::service;
        e.type = static_cast<uint8_t>(event);
        e.id = static_cast<interface_id_t>(service_index);
        e.reason = static_cast<uint8_t>(reason);
        e.failure_class = static_cast<uint8_t>(failure_class);
        e.route_generation = route_generation;
        e.value = 0;
        const bool queued = enqueue_event_unchecked(e, 0);
        end_submission();
        return queued ? ESP_OK : ESP_ERR_NO_MEM;
    }

    void net_manager::publish_event(netman_event_type_t type, interface_id_t old_id, interface_id_t new_id, reason_t reason)
    {
        netman_event_t event;
        event.type = type;
        event.old_interface_id = old_id;
        event.new_interface_id = new_id;
        event.reason = reason;
        event.route_generation = route_generation_;
        event.online = (new_id != invalid_interface_id);

        if (config_.on_event != nullptr) {
            config_.on_event(config_.on_event_context, event);
        }
    }

    void net_manager::set_default_netif_fallback()
    {
        // This IDF version has no supported API for clearing a manual default
        // override with NULL. Leave the previous override unchanged unless an
        // eligible managed interface is available as a safe fallback.
        esp_netif_t *best = nullptr;
        int best_priority = INT_MIN;
        const int64_t now = now_us();

        for (size_t i = 0; i < k_max_interfaces; ++i) {
            const interface_slot_t &slot = interfaces_[i];
            if (!is_eligible(slot, now) || slot.desc.netif == nullptr) {
                continue;
            }

            const int priority = esp_netif_get_route_prio(slot.desc.netif);
            if (best == nullptr || priority > best_priority) {
                best = slot.desc.netif;
                best_priority = priority;
            }
        }

        if (best != nullptr) {
            esp_err_t err = esp_netif_set_default_netif(best);
            if (err != ESP_OK) {
                ESP_LOGW(k_tag, "fallback default netif failed: 0x%x", err);
            }
        }
    }

    void net_manager::switch_to(interface_id_t target, reason_t reason)
    {
        if (target == active_interface_id_) {
            return;
        }

        const interface_id_t old_id = active_interface_id_;

        if (target != invalid_interface_id) {
            interface_slot_t &slot = interfaces_[target];
            const esp_err_t err = esp_netif_set_default_netif(slot.desc.netif);
            if (err != ESP_OK || esp_netif_get_default_netif() != slot.desc.netif) {
                ESP_LOGE(k_tag, "failed to set default netif for %s: 0x%x", slot.desc.name, err);
                return;
            }
            slot.selected_since_us = now_us();
        } else {
            set_default_netif_fallback();
        }

        route_generation_++;
        publish_event(netman_event_type_t::route_changing, old_id, target, reason);
        active_interface_id_ = target;
        publish_event(netman_event_type_t::route_changed, old_id, target, reason);
        if (old_id == invalid_interface_id && target != invalid_interface_id) {
            publish_event(netman_event_type_t::network_online, old_id, target, reason);
        } else if (old_id != invalid_interface_id && target == invalid_interface_id) {
            publish_event(netman_event_type_t::network_offline, old_id, target, reason);
        }
        ESP_LOGI(
            k_tag, "route switched from %u to %u, reason=%u, generation=%" PRIu32, static_cast<unsigned>(old_id), static_cast<unsigned>(target),
            static_cast<unsigned>(reason), route_generation_
        );
    }

    void net_manager::note_interface_failure(interface_id_t id)
    {
        interface_slot_t &slot = interfaces_[id];
        if (!slot.registered || !slot.admin_enabled) {
            return;
        }

        const int64_t now = now_us();
        if (slot.retry_at_us != 0 && now < slot.retry_at_us) {
            return;
        }

        if (slot.failure_streak < UINT16_MAX) {
            slot.failure_streak++;
        }

        int64_t backoff_ms = CONFIG_NETMAN_RECOVER_BACKOFF_INITIAL_MS;
        if (backoff_ms > CONFIG_NETMAN_RECOVER_BACKOFF_MAX_MS) {
            backoff_ms = CONFIG_NETMAN_RECOVER_BACKOFF_MAX_MS;
        }
        for (uint16_t i = 1; i < slot.failure_streak; ++i) {
            if (backoff_ms >= CONFIG_NETMAN_RECOVER_BACKOFF_MAX_MS / CONFIG_NETMAN_RECOVER_BACKOFF_MULTIPLIER) {
                backoff_ms = CONFIG_NETMAN_RECOVER_BACKOFF_MAX_MS;
                break;
            }
            backoff_ms *= CONFIG_NETMAN_RECOVER_BACKOFF_MULTIPLIER;
        }

        slot.retry_at_us = now + (backoff_ms * k_us_per_ms);
        slot.quarantine_until_us = slot.retry_at_us;
        slot.health = 3;
        ESP_LOGI(
            k_tag, "interface %u failure streak %u, retry in %lld ms", static_cast<unsigned>(id), static_cast<unsigned>(slot.failure_streak),
            static_cast<long long>(backoff_ms)
        );
    }

    void net_manager::request_recover(interface_id_t id)
    {
        interface_slot_t &slot = interfaces_[id];
        if (!slot.registered || !slot.admin_enabled) {
            return;
        }

        const int64_t now = now_us();
        if (slot.retry_at_us != 0 && now < slot.retry_at_us) {
            return;
        }

        if (slot.ops.recover == nullptr) {
            return;
        }
        if (slot.op_in_progress) {
            return;
        }

        slot.retry_at_us = 0;
        slot.generation++;
        slot.recover_count++;
        slot.op_in_progress = true;
        slot.operation_deadline_us = now + (static_cast<int64_t>(CONFIG_NETMAN_RECOVER_OPERATION_TIMEOUT_MS) * k_us_per_ms);
        slot.last_reason = reason_t::recover_started;
        slot.last_change_us = now;

        ESP_LOGI(k_tag, "requesting recovery for interface %u generation %" PRIu32, static_cast<unsigned>(id), slot.generation);
        const esp_err_t err = slot.ops.recover(slot.context);
        if (err != ESP_OK) {
            ESP_LOGW(k_tag, "recover request failed immediately for interface %u: 0x%x", static_cast<unsigned>(id), err);
            slot.op_in_progress = false;
            slot.operation_deadline_us = 0;
            slot.last_reason = reason_t::recover_failed;
            note_interface_failure(id);
        }
    }

    void net_manager::handle_recovery_deadlines()
    {
        const int64_t now = now_us();
        for (size_t i = 0; i < k_max_interfaces; ++i) {
            interface_slot_t &slot = interfaces_[i];
            if (slot.registered && slot.op_in_progress && slot.operation_deadline_us != 0 && now >= slot.operation_deadline_us) {
                slot.op_in_progress = false;
                slot.operation_deadline_us = 0;
                slot.last_reason = reason_t::recover_failed;
                note_interface_failure(static_cast<interface_id_t>(i));
            }
            if (slot.registered && slot.retry_at_us != 0 && now >= slot.retry_at_us) {
                request_recover(static_cast<interface_id_t>(i));
            }
        }
    }

    void net_manager::handle_resync()
    {
        if (!take_resync_required()) {
            return;
        }

        for (size_t i = 0; i < k_max_interfaces; ++i) {
            if (interfaces_[i].registered) {
                update_slot_from_netif(interfaces_[i]);
            }
        }
        handle_recovery_deadlines();
        reconcile();
        ESP_LOGW(k_tag, "queue overflow detected, resynced slot snapshots");
    }

    void net_manager::schedule_deadline()
    {
        const int64_t now = now_us();
        int64_t deadline = INT64_MAX;
        bool deadline_due = false;

        for (size_t i = 0; i < k_max_interfaces; ++i) {
            const interface_slot_t &slot = interfaces_[i];
            if (!slot.registered) {
                continue;
            }

            if (slot.retry_at_us != 0) {
                if (slot.retry_at_us <= now) {
                    deadline_due = true;
                } else if (slot.retry_at_us < deadline) {
                    deadline = slot.retry_at_us;
                }
            }
            if (slot.quarantine_until_us > now && slot.quarantine_until_us < deadline) {
                deadline = slot.quarantine_until_us;
            }
            if (slot.op_in_progress && slot.operation_deadline_us != 0) {
                if (slot.operation_deadline_us <= now) {
                    deadline_due = true;
                } else if (slot.operation_deadline_us < deadline) {
                    deadline = slot.operation_deadline_us;
                }
            }
        }

        if (CONFIG_NETMAN_AUTO_FAILBACK && active_interface_id_ != invalid_interface_id) {
            const interface_slot_t &active_slot = interfaces_[active_interface_id_];
            if (is_eligible(active_slot, now)) {
                const interface_id_t best = select_best_interface(interfaces_, k_max_interfaces, now);
                if (best != invalid_interface_id && best != active_interface_id_ && slot_priority(interfaces_[best]) > slot_priority(active_slot)) {
                    const int64_t hold_deadline = interfaces_[best].eligible_since_us +
                                                  (static_cast<int64_t>(CONFIG_NETMAN_FAILBACK_HOLD_MS) * k_us_per_ms);
                    const int64_t dwell_deadline = active_slot.selected_since_us + (static_cast<int64_t>(CONFIG_NETMAN_MIN_DWELL_MS) * k_us_per_ms);
                    const int64_t failback_deadline = (hold_deadline > dwell_deadline) ? hold_deadline : dwell_deadline;
                    if (failback_deadline <= now) {
                        deadline_due = true;
                    } else if (failback_deadline < deadline) {
                        deadline = failback_deadline;
                    }
                }
            }
        }

        if (deadline_due) {
            if (timer_active_) {
                esp_timer_stop(timer_);
                timer_active_ = false;
                timer_deadline_us_ = 0;
            }
            if (task_ != nullptr) {
                xTaskNotify(task_, notify_timer_due, eSetBits);
            }
            return;
        }

        if (deadline == INT64_MAX) {
            if (timer_active_) {
                esp_timer_stop(timer_);
                timer_active_ = false;
                timer_deadline_us_ = 0;
            }
            return;
        }

        if (timer_active_ && timer_deadline_us_ == deadline) {
            return;
        }

        if (timer_active_) {
            esp_timer_stop(timer_);
        }

        const uint64_t delay_us = static_cast<uint64_t>(deadline - now);
        const esp_err_t err = esp_timer_start_once(timer_, delay_us);
        if (err != ESP_OK) {
            ESP_LOGW(k_tag, "failed to start deadline timer: 0x%x", err);
            timer_active_ = false;
            return;
        }

        timer_active_ = true;
        timer_deadline_us_ = deadline;
    }

    void net_manager::update_snapshot()
    {
        status_snapshot_t snapshot;
        std::memset(&snapshot, 0, sizeof(snapshot));

        snapshot.started = started_;
        snapshot.online = (active_interface_id_ != invalid_interface_id);
        snapshot.active_interface_id = active_interface_id_;
        snapshot.route_generation = route_generation_;
        snapshot.queue_overflow_count = get_queue_overflow_count();
        snapshot.interface_count = 0;
        snapshot.service_count = 0;

        const int64_t now = now_us();
        for (size_t i = 0; i < k_max_interfaces; ++i) {
            const interface_slot_t &slot = interfaces_[i];
            if (!slot.registered) {
                continue;
            }

            interface_status_t &out = snapshot.interfaces[snapshot.interface_count++];
            out.id = static_cast<interface_id_t>(i);
            out.registered = true;
            out.admin_enabled = slot.admin_enabled;
            out.link_up = slot.link_up;
            out.ipv4_ready = slot.ipv4_ready;
            out.ipv6_ready = slot.ipv6_ready;
            out.eligible = is_eligible(slot, now);
            out.selected = (static_cast<interface_id_t>(i) == active_interface_id_);
            out.health = slot.health;
            out.priority = slot.desc.priority;
            out.failure_streak = slot.failure_streak;
            out.recover_count = slot.recover_count;
            out.generation = slot.generation;
            out.operation_in_progress = slot.op_in_progress;
            out.last_reason = slot.last_reason;
            out.last_change_us = slot.last_change_us;
            out.operation_deadline_us = slot.operation_deadline_us;
            out.last_path_success_us = slot.last_path_success_us;
            std::snprintf(out.if_name, sizeof(out.if_name), "%s", slot.if_name);
        }

        for (size_t i = 0; i < k_max_services; ++i) {
            const service_slot_t &slot = services_[i];
            if (!slot.registered) {
                continue;
            }

            service_status_t &out = snapshot.services[snapshot.service_count++];
            out.service_id = slot.desc.service_id;
            out.domain_id = slot.desc.domain_id;
            out.registered = true;
            out.enabled = slot.enabled;
            out.connected = slot.connected;
            out.connect_count = slot.connect_count;
            out.disconnect_count = slot.disconnect_count;
            out.error_count = slot.error_count;
            out.last_failure_class = slot.last_failure_class;
            out.last_reason = slot.last_reason;
            out.route_generation = slot.route_generation;
            out.last_path_success_us = slot.last_path_success_us;
        }

        if (status_mutex_ != nullptr && xSemaphoreTake(status_mutex_, pdMS_TO_TICKS(100)) == pdTRUE) {
            cached_status_ = snapshot;
            xSemaphoreGive(status_mutex_);
        }
    }

    void net_manager::handle_interface_event(const event_t &event)
    {
        if (event.id >= k_max_interfaces) {
            return;
        }

        interface_slot_t &slot = interfaces_[event.id];
        if (!slot.registered) {
            return;
        }

        const int64_t now = now_us();
        slot.last_change_us = now;
        const reason_t reported_reason = static_cast<reason_t>(event.reason);
        const auto reason_or = [reported_reason](reason_t fallback) {
            return (reported_reason == reason_t::none) ? fallback : reported_reason;
        };

        switch (static_cast<interface_event_t>(event.type)) {
        case interface_event_t::link_up:
            slot.link_up = true;
            slot.last_reason = reason_or(reason_t::link_up);
            break;
        case interface_event_t::link_down:
            slot.link_up = false;
            slot.ipv4_ready = false;
            slot.ipv6_ready = false;
            slot.last_reason = reason_or(reason_t::link_down);
            note_interface_failure(event.id);
            break;
        case interface_event_t::ipv4_ready:
            slot.ipv4_ready = true;
            slot.last_reason = reason_or(reason_t::ipv4_ready);
            slot.failure_streak = 0;
            slot.health = 1;
            slot.retry_at_us = 0;
            slot.quarantine_until_us = 0;
            break;
        case interface_event_t::ipv4_lost:
            slot.ipv4_ready = false;
            slot.last_reason = reason_or(reason_t::ipv4_lost);
            note_interface_failure(event.id);
            break;
        case interface_event_t::ipv6_ready:
            slot.ipv6_ready = true;
            slot.last_reason = reason_or(reason_t::ipv6_ready);
            break;
        case interface_event_t::ipv6_lost:
            slot.ipv6_ready = false;
            slot.last_reason = reason_or(reason_t::ipv6_lost);
            if (!slot.ipv4_ready) {
                note_interface_failure(event.id);
            }
            break;
        case interface_event_t::op_done:
            if (event.generation == slot.generation) {
                slot.op_in_progress = false;
                slot.operation_deadline_us = 0;
                slot.last_reason = reason_or(reason_t::recover_ok);
                slot.failure_streak = 0;
                slot.health = 1;
                slot.retry_at_us = 0;
                slot.quarantine_until_us = 0;
            }
            break;
        case interface_event_t::op_failed:
            if (event.generation == slot.generation) {
                slot.op_in_progress = false;
                slot.operation_deadline_us = 0;
                slot.last_reason = reason_or(reason_t::recover_failed);
                note_interface_failure(event.id);
            }
            break;
        case interface_event_t::health_ok:
            slot.health = 1;
            slot.failure_streak = 0;
            slot.last_reason = reason_or(reason_t::health_ok);
            slot.retry_at_us = 0;
            slot.quarantine_until_us = 0;
            break;
        case interface_event_t::health_failed:
            slot.health = 2;
            slot.last_reason = reason_or(reason_t::health_failed);
            break;
        case interface_event_t::admin_up:
            if (slot.ops.admin_up != nullptr) {
                const esp_err_t err = slot.ops.admin_up(slot.context);
                if (err != ESP_OK) {
                    ESP_LOGW(k_tag, "admin-up request failed for interface %u: 0x%x", static_cast<unsigned>(event.id), err);
                    break;
                }
            }
            slot.admin_enabled = true;
            slot.last_reason = reason_or(reason_t::admin_up);
            break;
        case interface_event_t::admin_down:
            if (slot.ops.admin_down != nullptr) {
                const esp_err_t err = slot.ops.admin_down(slot.context);
                if (err != ESP_OK) {
                    ESP_LOGW(k_tag, "admin-down request failed for interface %u: 0x%x", static_cast<unsigned>(event.id), err);
                    break;
                }
            }
            slot.admin_enabled = false;
            slot.last_reason = reason_or(reason_t::admin_down);
            break;
        case interface_event_t::none:
            break;
        }
    }

    void net_manager::handle_service_event(const event_t &event)
    {
        if (event.id >= k_max_services) {
            return;
        }

        service_slot_t &slot = services_[event.id];
        if (!slot.registered) {
            return;
        }

        const int64_t now = now_us();
        const bool current_route = (event.route_generation == route_generation_);
        const reason_t reported_reason = static_cast<reason_t>(event.reason);
        switch (static_cast<service_event_t>(event.type)) {
        case service_event_t::connected:
            slot.connect_count++;
            if (!current_route) {
                break;
            }
            slot.connected = true;
            slot.route_generation = event.route_generation;
            slot.last_reason = (reported_reason == reason_t::none) ? reason_t::service_connected : reported_reason;
            slot.last_path_success_us = now;
            if (active_interface_id_ != invalid_interface_id) {
                interfaces_[active_interface_id_].last_path_success_us = now;
            }
            break;
        case service_event_t::disconnected:
            slot.disconnect_count++;
            if (!current_route) {
                break;
            }
            slot.connected = false;
            slot.last_failure_class = static_cast<failure_class_t>(event.failure_class);
            slot.last_reason = (reported_reason == reason_t::none) ? reason_t::service_disconnected : reported_reason;
            slot.route_generation = event.route_generation;
            break;
        case service_event_t::error:
            slot.error_count++;
            if (!current_route) {
                break;
            }
            slot.connected = false;
            slot.last_failure_class = static_cast<failure_class_t>(event.failure_class);
            slot.last_reason = (reported_reason == reason_t::none) ? reason_t::service_error : reported_reason;
            slot.route_generation = event.route_generation;
            break;
        case service_event_t::path_success:
            if (!current_route) {
                break;
            }
            slot.last_path_success_us = now;
            slot.last_reason = (reported_reason == reason_t::none) ? reason_t::service_path_success : reported_reason;
            slot.route_generation = event.route_generation;
            if (active_interface_id_ != invalid_interface_id) {
                interfaces_[active_interface_id_].last_path_success_us = now;
            }
            break;
        }
    }

    void net_manager::reconcile()
    {
        const int64_t now = now_us();

        for (size_t i = 0; i < k_max_interfaces; ++i) {
            interface_slot_t &slot = interfaces_[i];
            if (!slot.registered) {
                slot.eligible_since_us = 0;
                continue;
            }

            if (is_eligible(slot, now)) {
                if (slot.eligible_since_us == 0) {
                    slot.eligible_since_us = now;
                }
            } else {
                slot.eligible_since_us = 0;
            }
        }

        const interface_id_t best = select_best_interface(interfaces_, k_max_interfaces, now);
        const interface_id_t active = active_interface_id_;

        if (active == invalid_interface_id) {
            if (best != invalid_interface_id) {
                switch_to(best, reason_t::selection);
            }
            return;
        }

        if (!interfaces_[active].registered) {
            active_interface_id_ = invalid_interface_id;
            if (best != invalid_interface_id) {
                switch_to(best, reason_t::selection);
            }
            return;
        }

        const bool active_eligible = is_eligible(interfaces_[active], now);
        if (!active_eligible) {
            if (best != invalid_interface_id) {
                switch_to(best, reason_t::failover);
            } else {
                switch_to(invalid_interface_id, reason_t::offline);
            }
            return;
        }

        if (CONFIG_NETMAN_AUTO_FAILBACK && best != invalid_interface_id && best != active) {
            const interface_slot_t &active_slot = interfaces_[active];
            const interface_slot_t &best_slot = interfaces_[best];
            if (slot_priority(best_slot) > slot_priority(active_slot)) {
                const int64_t hold_us = static_cast<int64_t>(CONFIG_NETMAN_FAILBACK_HOLD_MS) * k_us_per_ms;
                const int64_t dwell_us = static_cast<int64_t>(CONFIG_NETMAN_MIN_DWELL_MS) * k_us_per_ms;
                const bool hold_ok = (now - best_slot.eligible_since_us) >= hold_us;
                const bool dwell_ok = (now - active_slot.selected_since_us) >= dwell_us;
                if (hold_ok && dwell_ok) {
                    switch_to(best, reason_t::failback);
                }
            }
        }
    }

    void net_manager::process_event(const event_t &event, bool &stop_requested)
    {
        stop_requested = false;

        switch (event.source) {
        case event_source_t::interface:
            handle_interface_event(event);
            reconcile();
            break;
        case event_source_t::service:
            handle_service_event(event);
            break;
        case event_source_t::core:
            if (static_cast<core_event_t>(event.type) == core_event_t::recover_request) {
                request_recover(event.id);
                reconcile();
            } else if (static_cast<core_event_t>(event.type) == core_event_t::shutdown) {
                stop_requested = true;
            }
            break;
        case event_source_t::none:
            break;
        }
    }

    void net_manager::task_main()
    {
        while (true) {
            uint32_t notification = 0;
            if (xTaskNotifyWait(0, UINT32_MAX, &notification, portMAX_DELAY) != pdTRUE ||
                (notification & notify_start) == 0) {
                continue;
            }

            ESP_LOGI(k_tag, "manager task started");
            reconcile();
            schedule_deadline();
            update_snapshot();

            bool stop_requested = false;
            while (!stop_requested) {
                if ((notification & notify_timer_due) != 0) {
                    timer_active_ = false;
                    timer_deadline_us_ = 0;
                    handle_recovery_deadlines();
                    reconcile();
                }

                event_t event;
                while (!stop_requested && xQueueReceive(queue_, &event, 0) == pdTRUE) {
                    process_event(event, stop_requested);
                }

                handle_resync();
                if (stop_requested) {
                    break;
                }

                schedule_deadline();
                update_snapshot();

                notification = 0;
                if (xTaskNotifyWait(0, UINT32_MAX, &notification, portMAX_DELAY) != pdTRUE) {
                    notification = 0;
                }
            }

            __atomic_store_n(&accepting_events_, false, __ATOMIC_RELEASE);
            while (__atomic_load_n(&submission_count_, __ATOMIC_ACQUIRE) != 0) {
                taskYIELD();
            }
            if (timer_active_) {
                const esp_err_t err = esp_timer_stop(timer_);
                if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
                    ESP_LOGW(k_tag, "failed to stop deadline timer: 0x%x", err);
                }
                timer_active_ = false;
                timer_deadline_us_ = 0;
            }

            set_default_netif_fallback();
            active_interface_id_ = invalid_interface_id;
            started_ = false;
            xQueueReset(queue_);
            update_snapshot();
            xSemaphoreGive(stopped_sem_);
            ESP_LOGI(k_tag, "manager task stopped");
        }
    }

    void net_manager::task_main_stub(void *arg) noexcept
    {
        net_manager *m = static_cast<net_manager *>(arg);
        if (m != nullptr) {
            m->task_main();
        }
    }

    void net_manager::timer_callback_stub(void *arg) noexcept
    {
        net_manager *m = static_cast<net_manager *>(arg);
        if (m == nullptr || m->task_ == nullptr || !__atomic_load_n(&m->accepting_events_, __ATOMIC_ACQUIRE)) {
            return;
        }

        xTaskNotify(m->task_, notify_timer_due, eSetBits);
    }

    uint8_t net_manager::find_service_index(service_id_t service_id) const
    {
        for (size_t i = 0; i < k_max_services; ++i) {
            if (services_[i].registered && services_[i].desc.service_id == service_id) {
                return static_cast<uint8_t>(i);
            }
        }
        return 0xff;
    }

    esp_err_t net_manager::init(const netman_config_t &config) noexcept
    {
        if (initialized_) {
            return ESP_OK;
        }

        config_ = config;
        std::memset(interfaces_, 0, sizeof(interfaces_));
        std::memset(services_, 0, sizeof(services_));
        std::memset(&cached_status_, 0, sizeof(cached_status_));
        queue_overflow_count_ = 0;
        interface_count_ = 0;
        service_count_ = 0;
        active_interface_id_ = invalid_interface_id;
        route_generation_ = 0;
        started_ = false;
        accepting_events_ = false;
        submission_count_ = 0;
        resync_required_ = false;
        timer_active_ = false;
        timer_deadline_us_ = 0;

        queue_ = xQueueCreate(k_event_queue_len, sizeof(event_t));
        if (queue_ == nullptr) {
            return ESP_ERR_NO_MEM;
        }

        status_mutex_ = xSemaphoreCreateMutex();
        if (status_mutex_ == nullptr) {
            vQueueDelete(queue_);
            queue_ = nullptr;
            return ESP_ERR_NO_MEM;
        }

        stopped_sem_ = xSemaphoreCreateBinary();
        if (stopped_sem_ == nullptr) {
            vSemaphoreDelete(status_mutex_);
            status_mutex_ = nullptr;
            vQueueDelete(queue_);
            queue_ = nullptr;
            return ESP_ERR_NO_MEM;
        }

        esp_timer_create_args_t timer_args;
        std::memset(&timer_args, 0, sizeof(timer_args));
        timer_args.name = "netman_deadline";
        timer_args.callback = &net_manager::timer_callback_stub;
        timer_args.arg = this;
        timer_args.dispatch_method = ESP_TIMER_TASK;
        timer_args.skip_unhandled_events = true;

        const esp_err_t err = esp_timer_create(&timer_args, &timer_);
        if (err != ESP_OK) {
            vSemaphoreDelete(stopped_sem_);
            stopped_sem_ = nullptr;
            vSemaphoreDelete(status_mutex_);
            status_mutex_ = nullptr;
            vQueueDelete(queue_);
            queue_ = nullptr;
            return err;
        }

        task_ = xTaskCreateStatic(
            &net_manager::task_main_stub, "netman", CONFIG_NETMAN_TASK_STACK_SIZE, this, static_cast<UBaseType_t>(config_.task_priority), task_stack_,
            &task_storage_
        );
        if (task_ == nullptr) {
            esp_timer_delete(timer_);
            timer_ = nullptr;
            vSemaphoreDelete(stopped_sem_);
            stopped_sem_ = nullptr;
            vSemaphoreDelete(status_mutex_);
            status_mutex_ = nullptr;
            vQueueDelete(queue_);
            queue_ = nullptr;
            return ESP_ERR_NO_MEM;
        }

        initialized_ = true;
        ESP_LOGI(k_tag, "initialized");
        return ESP_OK;
    }

    esp_err_t net_manager::deinit() noexcept
    {
        if (!initialized_) {
            return ESP_OK;
        }
        if (started_) {
            return ESP_ERR_INVALID_STATE;
        }

        __atomic_store_n(&accepting_events_, false, __ATOMIC_RELEASE);
        if (timer_ != nullptr) {
            esp_timer_stop(timer_);
            esp_timer_delete(timer_);
            timer_ = nullptr;
        }
        if (task_ != nullptr) {
            vTaskSuspend(task_);
            vTaskDelete(task_);
            task_ = nullptr;
        }
        if (stopped_sem_ != nullptr) {
            vSemaphoreDelete(stopped_sem_);
            stopped_sem_ = nullptr;
        }
        if (status_mutex_ != nullptr) {
            vSemaphoreDelete(status_mutex_);
            status_mutex_ = nullptr;
        }
        if (queue_ != nullptr) {
            vQueueDelete(queue_);
            queue_ = nullptr;
        }

        std::memset(interfaces_, 0, sizeof(interfaces_));
        std::memset(services_, 0, sizeof(services_));
        std::memset(&cached_status_, 0, sizeof(cached_status_));
        interface_count_ = 0;
        service_count_ = 0;
        active_interface_id_ = invalid_interface_id;
        route_generation_ = 0;
        queue_overflow_count_ = 0;
        submission_count_ = 0;
        initialized_ = false;
        return ESP_OK;
    }

    esp_err_t net_manager::start() noexcept
    {
        if (!initialized_) {
            return ESP_ERR_INVALID_STATE;
        }
        if (started_) {
            return ESP_OK;
        }
        if (interface_count_ == 0) {
            return ESP_ERR_INVALID_STATE;
        }

        for (size_t i = 0; i < k_max_interfaces; ++i) {
            if (interfaces_[i].registered) {
                update_slot_from_netif(interfaces_[i]);
            }
        }

        xQueueReset(queue_);
        xSemaphoreTake(stopped_sem_, 0);

        started_ = true;
        __atomic_store_n(&accepting_events_, true, __ATOMIC_RELEASE);
        xTaskNotify(task_, notify_start, eSetBits);

        return ESP_OK;
    }

    esp_err_t net_manager::stop(uint32_t timeout_ms) noexcept
    {
        if (!started_) {
            return ESP_OK;
        }
        if (xTaskGetCurrentTaskHandle() == task_) {
            return ESP_ERR_INVALID_STATE;
        }

        event_t event;
        event.source = event_source_t::core;
        event.type = static_cast<uint8_t>(core_event_t::shutdown);

        const TickType_t wait_ticks = pdMS_TO_TICKS(timeout_ms);
        const TickType_t started_at = xTaskGetTickCount();
        if (!enqueue_event(event, wait_ticks)) {
            return ESP_ERR_TIMEOUT;
        }

        const TickType_t elapsed = xTaskGetTickCount() - started_at;
        const TickType_t remaining = (elapsed < wait_ticks) ? (wait_ticks - elapsed) : 0;
        if (xSemaphoreTake(stopped_sem_, remaining) != pdTRUE) {
            return ESP_ERR_TIMEOUT;
        }

        return ESP_OK;
    }

    esp_err_t
    net_manager::register_interface(const interface_desc_t &desc, const interface_ops_t &ops, void *context, interface_id_t &out_id) noexcept
    {
        if (started_) {
            return ESP_ERR_INVALID_STATE;
        }
        if (desc.netif == nullptr || desc.name == nullptr) {
            return ESP_ERR_INVALID_ARG;
        }

        for (size_t i = 0; i < k_max_interfaces; ++i) {
            if (interfaces_[i].registered && interfaces_[i].desc.netif == desc.netif) {
                return ESP_ERR_INVALID_STATE;
            }
        }

        for (size_t i = 0; i < k_max_interfaces; ++i) {
            interface_slot_t &slot = interfaces_[i];
            if (slot.registered) {
                continue;
            }

            uint32_t generation = slot.generation + 1;
            if (generation == 0) {
                generation = 1;
            }
            std::memset(&slot, 0, sizeof(slot));
            slot.desc = desc;
            slot.ops = ops;
            slot.context = context;
            slot.registered = true;
            slot.admin_enabled = desc.enabled;
            slot.generation = generation;

            esp_netif_set_route_prio(desc.netif, desc.priority);

            if (desc.if_name != nullptr) {
                std::snprintf(slot.if_name, sizeof(slot.if_name), "%s", desc.if_name);
            } else {
                const esp_err_t err = esp_netif_get_netif_impl_name(desc.netif, slot.if_name);
                if (err != ESP_OK) {
                    std::snprintf(slot.if_name, sizeof(slot.if_name), "%s", desc.name);
                }
            }

            out_id = static_cast<interface_id_t>(i);
            interface_count_++;
            ESP_LOGI(
                k_tag, "registered interface %u (%s), if_name=%s, priority=%d", static_cast<unsigned>(out_id), slot.desc.name, slot.if_name,
                slot.desc.priority
            );
            return ESP_OK;
        }

        return ESP_ERR_NO_MEM;
    }

    esp_err_t net_manager::unregister_interface(interface_id_t id) noexcept
    {
        if (started_) {
            return ESP_ERR_INVALID_STATE;
        }
        if (id >= k_max_interfaces || !interfaces_[id].registered) {
            return ESP_ERR_INVALID_ARG;
        }

        const uint32_t generation = interfaces_[id].generation;
        std::memset(&interfaces_[id], 0, sizeof(interfaces_[id]));
        interfaces_[id].generation = generation;
        interface_count_--;
        return ESP_OK;
    }

    esp_err_t net_manager::set_interface_enabled(interface_id_t id, bool enabled) noexcept
    {
        if (id >= k_max_interfaces || !interfaces_[id].registered) {
            return ESP_ERR_INVALID_ARG;
        }

        if (!started_) {
            esp_err_t err = ESP_OK;
            if (enabled && interfaces_[id].ops.admin_up != nullptr) {
                err = interfaces_[id].ops.admin_up(interfaces_[id].context);
            } else if (!enabled && interfaces_[id].ops.admin_down != nullptr) {
                err = interfaces_[id].ops.admin_down(interfaces_[id].context);
            }
            if (err != ESP_OK) {
                return err;
            }
            interfaces_[id].admin_enabled = enabled;
            return ESP_OK;
        }

        interface_event_t event = enabled ? interface_event_t::admin_up : interface_event_t::admin_down;
        return enqueue_interface_event(id, 0, event, enabled ? reason_t::admin_up : reason_t::admin_down) ? ESP_OK : ESP_ERR_NO_MEM;
    }

    esp_err_t net_manager::set_interface_priority(interface_id_t id, int priority) noexcept
    {
        if (started_) {
            return ESP_ERR_INVALID_STATE;
        }
        if (id >= k_max_interfaces || !interfaces_[id].registered) {
            return ESP_ERR_INVALID_ARG;
        }

        interfaces_[id].desc.priority = priority;
        esp_netif_set_route_prio(interfaces_[id].desc.netif, priority);
        return ESP_OK;
    }

    esp_err_t net_manager::register_service_observer(const service_observer_desc_t &desc) noexcept
    {
        if (started_) {
            return ESP_ERR_INVALID_STATE;
        }
        if (CONFIG_NETMAN_MAX_SERVICE_OBSERVERS == 0) {
            return ESP_ERR_NOT_SUPPORTED;
        }
        if (desc.service_id == nullptr || desc.domain_id == nullptr || desc.name == nullptr) {
            return ESP_ERR_INVALID_ARG;
        }

        if (find_service_index(desc.service_id) != 0xff) {
            return ESP_ERR_INVALID_STATE;
        }

        for (size_t i = 0; i < k_max_services; ++i) {
            service_slot_t &slot = services_[i];
            if (slot.registered) {
                continue;
            }

            std::memset(&slot, 0, sizeof(slot));
            slot.desc = desc;
            slot.registered = true;
            slot.enabled = desc.enabled;
            service_count_++;
            ESP_LOGI(k_tag, "registered service observer %u (%s)", static_cast<unsigned>(i), slot.desc.name);
            return ESP_OK;
        }

        return ESP_ERR_NO_MEM;
    }

    esp_err_t net_manager::unregister_service_observer(service_id_t service_id) noexcept
    {
        if (started_) {
            return ESP_ERR_INVALID_STATE;
        }

        const uint8_t index = find_service_index(service_id);
        if (index == 0xff) {
            return ESP_ERR_INVALID_ARG;
        }

        std::memset(&services_[index], 0, sizeof(services_[index]));
        service_count_--;
        return ESP_OK;
    }

    esp_err_t net_manager::report_interface(interface_id_t id, uint32_t generation, interface_event_t event, reason_t reason) noexcept
    {
        if (id >= k_max_interfaces) {
            return ESP_ERR_INVALID_ARG;
        }

        if (!__atomic_load_n(&accepting_events_, __ATOMIC_ACQUIRE)) {
            return ESP_ERR_INVALID_STATE;
        }
        if (enqueue_interface_event(id, generation, event, reason)) {
            return ESP_OK;
        }
        return __atomic_load_n(&accepting_events_, __ATOMIC_ACQUIRE) ? ESP_ERR_NO_MEM : ESP_ERR_INVALID_STATE;
    }

    esp_err_t net_manager::handle_connect(service_id_t service_id, domain_id_t domain_id, uint32_t route_generation) noexcept
    {
        return enqueue_service_event(
            service_id, service_event_t::connected, domain_id, failure_class_t::none, reason_t::service_connected, route_generation
        );
    }

    esp_err_t net_manager::handle_path_success(service_id_t service_id, domain_id_t domain_id, uint32_t route_generation) noexcept
    {
        return enqueue_service_event(
            service_id, service_event_t::path_success, domain_id, failure_class_t::none, reason_t::service_path_success, route_generation
        );
    }

    esp_err_t net_manager::handle_disconnect(
        service_id_t service_id, domain_id_t domain_id, failure_class_t failure_class, reason_t reason, uint32_t route_generation
    ) noexcept
    {
        return enqueue_service_event(service_id, service_event_t::disconnected, domain_id, failure_class, reason, route_generation);
    }

    esp_err_t net_manager::handle_client_error(
        service_id_t service_id, domain_id_t domain_id, failure_class_t failure_class, reason_t reason, uint32_t route_generation
    ) noexcept
    {
        return enqueue_service_event(service_id, service_event_t::error, domain_id, failure_class, reason, route_generation);
    }

    esp_err_t net_manager::get_status(status_snapshot_t &out) const noexcept
    {
        if (status_mutex_ == nullptr) {
            return ESP_ERR_INVALID_STATE;
        }

        if (xSemaphoreTake(status_mutex_, pdMS_TO_TICKS(100)) != pdTRUE) {
            return ESP_ERR_TIMEOUT;
        }
        out = cached_status_;
        xSemaphoreGive(status_mutex_);
        return ESP_OK;
    }

    bool net_manager::is_online() const noexcept
    {
        if (status_mutex_ == nullptr) {
            return false;
        }

        bool online = false;
        if (xSemaphoreTake(status_mutex_, pdMS_TO_TICKS(100)) == pdTRUE) {
            online = cached_status_.online;
            xSemaphoreGive(status_mutex_);
        }
        return online;
    }

    uint32_t net_manager::route_generation() const noexcept
    {
        if (status_mutex_ == nullptr) {
            return 0;
        }

        uint32_t generation = 0;
        if (xSemaphoreTake(status_mutex_, pdMS_TO_TICKS(100)) == pdTRUE) {
            generation = cached_status_.route_generation;
            xSemaphoreGive(status_mutex_);
        }
        return generation;
    }

    esp_err_t net_manager::force_recover_interface(interface_id_t id) noexcept
    {
        if (id >= k_max_interfaces) {
            return ESP_ERR_INVALID_ARG;
        }
        if (!__atomic_load_n(&accepting_events_, __ATOMIC_ACQUIRE)) {
            return ESP_ERR_INVALID_STATE;
        }

        event_t event;
        event.source = event_source_t::core;
        event.type = static_cast<uint8_t>(core_event_t::recover_request);
        event.id = id;
        if (enqueue_event(event, 0)) {
            return ESP_OK;
        }
        return __atomic_load_n(&accepting_events_, __ATOMIC_ACQUIRE) ? ESP_ERR_NO_MEM : ESP_ERR_INVALID_STATE;
    }

} // namespace netman
