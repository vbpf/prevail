// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

// Bidirectional map between Locations and integer element IDs.
// Same pattern as ZoneDomain's VertMap/RevMap (Location <-> VertId).

#include <map>
#include <optional>
#include <vector>

#include "crab/location.hpp"

namespace prevail {

/// Bidirectional map between Locations and DSU element IDs.
///
/// Maintains a partial bijection: every live Location maps to exactly one ID
/// and vice versa. Orphaned IDs (from detach) have no Location but still
/// occupy a slot in id_to_location.
class LocationIdMap {
    std::map<Location, size_t> location_to_id_;
    std::vector<std::optional<Location>> id_to_location_;

  public:
    LocationIdMap() = default;

    /// Look up the DSU element ID for a location, or nullopt if absent.
    [[nodiscard]]
    std::optional<size_t> find_id(const Location location) const {
        if (const auto it = location_to_id_.find(location); it != location_to_id_.end()) {
            return it->second;
        }
        return std::nullopt;
    }

    /// Look up the location for a DSU element ID, or nullopt if orphaned.
    [[nodiscard]]
    std::optional<Location> find_location(const size_t id) const {
        if (id < id_to_location_.size()) {
            return id_to_location_[id];
        }
        return std::nullopt;
    }

    /// Whether a location is present.
    [[nodiscard]]
    bool contains(const Location location) const {
        return location_to_id_.contains(location);
    }

    /// Insert or overwrite a bidirectional mapping. Grows id_to_location if needed.
    void insert(const Location location, const size_t id) {
        location_to_id_.insert_or_assign(location, id);
        while (id_to_location_.size() <= id) {
            id_to_location_.emplace_back(std::nullopt);
        }
        id_to_location_[id] = location;
    }

    /// Orphan an ID: remove its location mapping (if any), but keep the slot.
    void orphan(const size_t id) {
        if (id < id_to_location_.size()) {
            if (const auto& location = id_to_location_[id]) {
                location_to_id_.erase(*location);
            }
            id_to_location_[id] = std::nullopt;
        }
    }

    /// Orphan the old ID for a location (if any) without removing the location
    /// from location_to_id. Used by detach, which immediately re-inserts.
    void orphan_location(const Location location) {
        if (const auto it = location_to_id_.find(location); it != location_to_id_.end()) {
            id_to_location_[it->second] = std::nullopt;
        }
    }

    /// Number of ID slots (including orphaned).
    [[nodiscard]]
    size_t id_capacity() const {
        return id_to_location_.size();
    }

    /// Rename locations in-place. The underlying IDs and their relationships
    /// are unchanged — only the Location labels are swapped.
    /// Precondition: no destination is also a source in the same batch.
    void rename(const std::vector<std::pair<Location, Location>>& renaming) {
        for (const auto& [from, to] : renaming) {
            // Orphan any existing mapping for `to` first so renaming from an untracked
            // (top) source does not leave stale bindings on `to`.
            if (const auto dest = location_to_id_.find(to); dest != location_to_id_.end()) {
                id_to_location_[dest->second] = std::nullopt;
                location_to_id_.erase(dest);
            }
            if (const auto it = location_to_id_.find(from); it != location_to_id_.end()) {
                const size_t id = it->second;
                location_to_id_.erase(it);
                location_to_id_.insert_or_assign(to, id);
                id_to_location_[id] = to;
            }
        }
    }

    /// Iterate over all live (Location, ID) pairs.
    [[nodiscard]]
    const std::map<Location, size_t>& locations() const {
        return location_to_id_;
    }
};

} // namespace prevail
