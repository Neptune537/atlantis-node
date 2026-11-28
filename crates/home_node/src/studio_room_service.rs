//! # Lemuria Studio Virtual Workshop Room (`home_node::studio_room_service`)
//!
//! Hosts the operational 3D Virtual Room (`room_lemuria_studio`) inside the
//! HeavenlyBound Sovereign Club Home Node Fortress, allowing architects and
//! level designers to project, spawn, snap, and hot-reload Nautilus-anchored scenes.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Camera-relative 32-bit projection of the 3D Virtual Studio Holodeck pedestal
/// inside `room_lemuria_studio` on Nautilus.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StudioHolodeckProjection3D {
    pub camera_relative_pedestal_pos: [f32; 3],
    pub room_dimensions_m: [f32; 3],
    pub active_scene_uri: String,
    pub total_totems: usize,
    pub meshlet_clusters: usize,
    pub sabine_rt60_s: f32,
}

/// Interactive totem, mech, vehicle, or splat trophy hosted inside `room_lemuria_studio`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StudioRoomItem {
    pub name: String,
    pub category: String,
    pub position: [f32; 3],
    pub scale: [f32; 3],
    pub trigger_radius_meters: f32,
    pub is_gaussian_splat_cloud: bool,
}

/// Persistent operational state of the HeavenlyBound Node Virtual Studio Room.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LemuriaStudioRoomState {
    pub room_id: String,
    pub fortress_name: String,
    pub active_scene_uri: String,
    pub room_dimensions_m: [f32; 3],
    pub items: Vec<StudioRoomItem>,
    pub hot_reload_revision: u64,
}

/// Sovereign Home Node service governing the 3D Virtual Studio Workshop room.
#[derive(Debug, Clone)]
pub struct LemuriaStudioRoomService {
    pub studio_room_id: String,
    pub state: LemuriaStudioRoomState,
    pub session_id: Uuid,
}

impl LemuriaStudioRoomService {
    /// Initializes the Studio Workshop room seeded with HeavenlyBound Karman Sector assets.
    pub fn new(studio_room_id: impl Into<String>) -> Self {
        let room_id = studio_room_id.into();
        let seeded_items = vec![
            StudioRoomItem {
                name: "JulianAssaultMech_Totem".to_string(),
                category: "EsportsCombatUnit".to_string(),
                position: [0.0, 0.0, -15.0],
                scale: [1.5, 1.5, 1.5],
                trigger_radius_meters: 4.0,
                is_gaussian_splat_cloud: false,
            },
            StudioRoomItem {
                name: "CyberBike_CourierRover_Totem".to_string(),
                category: "HarvesterRover".to_string(),
                position: [-8.0, 0.0, -10.0],
                scale: [1.0, 1.0, 1.0],
                trigger_radius_meters: 2.5,
                is_gaussian_splat_cloud: false,
            },
            StudioRoomItem {
                name: "Sovereign_Lodge_Hearth_Counter".to_string(),
                category: "LodgeStorefront".to_string(),
                position: [12.0, 0.0, -5.0],
                scale: [1.0, 1.0, 1.0],
                trigger_radius_meters: 3.0,
                is_gaussian_splat_cloud: false,
            },
            StudioRoomItem {
                name: "Siren_Katana_Trophy_Splat".to_string(),
                category: "TournamentTrophy".to_string(),
                position: [12.0, 1.2, -5.0],
                scale: [0.8, 0.8, 0.8],
                trigger_radius_meters: 1.5,
                is_gaussian_splat_cloud: true,
            },
        ];

        Self {
            studio_room_id: room_id.clone(),
            state: LemuriaStudioRoomState {
                room_id,
                fortress_name: "HeavenlyBound Sovereign Citadel Node".to_string(),
                active_scene_uri: "Lemuria/assets/heavenlybound_narrative_scene.json".to_string(),
                room_dimensions_m: [22.0, 22.0, 6.0],
                items: seeded_items,
                hot_reload_revision: 1,
            },
            session_id: Uuid::new_v4(),
        }
    }

    /// Computes camera-relative 32-bit coordinates for rendering the Holodeck pedestal inside `room_lemuria_studio`.
    pub fn compute_holodeck_projection_3d(
        &self,
        room_ecef: [f64; 3],
        camera_ecef: [f64; 3],
    ) -> StudioHolodeckProjection3D {
        let rel = [
            (room_ecef[0] - camera_ecef[0]) as f32,
            (room_ecef[1] - camera_ecef[1]) as f32,
            (room_ecef[2] - camera_ecef[2]) as f32,
        ];
        // Sabine RT60 for studio dimensions (2904 m^3 / (1496 * 0.32))
        let rt60 = (0.161 * 2904.0) / (1496.0 * 0.32);
        let clusters = (self.state.items.len() * 12) + 16;

        StudioHolodeckProjection3D {
            camera_relative_pedestal_pos: rel,
            room_dimensions_m: self.state.room_dimensions_m,
            active_scene_uri: self.state.active_scene_uri.clone(),
            total_totems: self.state.items.len(),
            meshlet_clusters: clusters,
            sabine_rt60_s: rt60,
        }
    }

    /// Spawns a new asset or totem inside the Virtual Studio Room and increments hot-reload revision.
    pub fn spawn_room_item(&mut self, item: StudioRoomItem) {
        self.state.items.push(item);
        self.state.hot_reload_revision += 1;
    }

    /// Removes an item by name from the Virtual Studio Room.
    pub fn remove_room_item(&mut self, name: &str) -> bool {
        let before = self.state.items.len();
        self.state.items.retain(|i| i.name != name);
        let removed = self.state.items.len() < before;
        if removed {
            self.state.hot_reload_revision += 1;
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_studio_room_initialization() {
        let svc = LemuriaStudioRoomService::new("room_lemuria_studio");
        assert_eq!(svc.studio_room_id, "room_lemuria_studio");
        assert_eq!(svc.state.items.len(), 4);
        assert_eq!(svc.state.items[0].name, "JulianAssaultMech_Totem");
        assert!(svc.state.items[3].is_gaussian_splat_cloud);
    }

    #[test]
    fn test_studio_holodeck_projection_and_spawn() {
        let mut svc = LemuriaStudioRoomService::new("room_lemuria_studio");
        let room_ecef = [-3953082.51, 3358357.3, 3699073.16];
        let camera_ecef = [-3953080.51, 3358357.3, 3699070.16];

        let proj = svc.compute_holodeck_projection_3d(room_ecef, camera_ecef);
        assert!((proj.camera_relative_pedestal_pos[0] + 2.0).abs() < 1e-3);
        assert!((proj.camera_relative_pedestal_pos[2] - 3.0).abs() < 1e-3);
        assert_eq!(proj.total_totems, 4);
        assert!((proj.sabine_rt60_s - 0.976).abs() < 0.02);

        svc.spawn_room_item(StudioRoomItem {
            name: "Custom_Mecha_Pad".to_string(),
            category: "EsportsCombatUnit".to_string(),
            position: [2.0, 0.0, 4.0],
            scale: [1.0, 1.0, 1.0],
            trigger_radius_meters: 2.0,
            is_gaussian_splat_cloud: false,
        });
        assert_eq!(svc.state.items.len(), 5);
        assert_eq!(svc.state.hot_reload_revision, 2);
        assert!(svc.remove_room_item("Custom_Mecha_Pad"));
        assert_eq!(svc.state.items.len(), 4);
    }
}
