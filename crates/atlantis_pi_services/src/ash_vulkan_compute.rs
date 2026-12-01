//! # Real Headless `ash` Vulkan Compute Engine (`atlantis_pi_services::ash_vulkan_compute`)
//!
//! Compiles WGSL compute shaders via `naga` to SPIR-V at runtime and executes GPU-accelerated
//! depth key generation and bitonic sorting directly over Vulkan 1.1+ via `ash` without any
//! windowing/display dependency (ideal for Raspberry Pi `v3dv`, Mesa Lavapipe, Intel/AMD edge nodes).
//! Falls back transparently to CPU LSD radix sort only when no Vulkan ICD/device is available,
//! always reporting the honest active backend and hardware device name.

use ash::vk;
use bytemuck::{Pod, Zeroable};
use serde::{Deserialize, Serialize};
use std::ffi::CStr;
use std::path::{Path, PathBuf};

pub const WGSL_SPLAT_DEPTH_KEYS: &str = r#"
struct PushConstants {
    count: u32,
    padded_count: u32,
    sort_back_to_front: u32,
    _pad: u32,
};

struct SortEntry {
    key: u32,
    index: u32,
};

var<immediate> pc: PushConstants;
@group(0) @binding(0) var<storage, read> positions: array<vec4<f32>>;
@group(0) @binding(1) var<storage, read_write> entries: array<SortEntry>;

@compute @workgroup_size(64, 1, 1)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
    let idx = gid.x;
    if (idx >= pc.padded_count) {
        return;
    }
    if (idx >= pc.count) {
        entries[idx].key = 0xFFFFFFFFu;
        entries[idx].index = 0xFFFFFFFFu;
        return;
    }
    let p = positions[idx].xyz;
    let dist_sq = dot(p, p);
    let bits = bitcast<u32>(dist_sq) >> 1u;
    let key = select(bits, 0x7FFFFFFFu - bits, pc.sort_back_to_front != 0u);
    entries[idx].key = key;
    entries[idx].index = idx;
}
"#;

pub const WGSL_BITONIC_SORT_STEP: &str = r#"
struct PushConstants {
    stage_k: u32,
    substep_j: u32,
    padded_count: u32,
    _pad: u32,
};

struct SortEntry {
    key: u32,
    index: u32,
};

var<immediate> pc: PushConstants;
@group(0) @binding(0) var<storage, read> _positions: array<vec4<f32>>;
@group(0) @binding(1) var<storage, read_write> entries: array<SortEntry>;

@compute @workgroup_size(64, 1, 1)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
    let i = gid.x;
    if (i >= pc.padded_count) {
        return;
    }
    let ixj = i ^ pc.substep_j;
    if (ixj > i && ixj < pc.padded_count) {
        let a = entries[i];
        let b = entries[ixj];
        let ascending = (i & pc.stage_k) == 0u;
        let swap_asc = ascending && (a.key > b.key || (a.key == b.key && a.index > b.index));
        let swap_desc = (!ascending) && (a.key < b.key || (a.key == b.key && a.index < b.index));
        if (swap_asc || swap_desc) {
            entries[i] = b;
            entries[ixj] = a;
        }
    }
}
"#;

/// Compiles a WGSL compute shader string into validated SPIR-V words via `naga`.
pub fn compile_wgsl_to_spirv(wgsl: &str) -> Result<Vec<u32>, String> {
    let module = naga::front::wgsl::parse_str(wgsl)
        .map_err(|e| format!("WGSL parse error: {}", e.emit_to_string(wgsl)))?;
    let mut validator = naga::valid::Validator::new(
        naga::valid::ValidationFlags::all(),
        naga::valid::Capabilities::IMMEDIATES,
    );
    let info = validator
        .validate(&module)
        .map_err(|e| format!("WGSL validation error: {:?}", e))?;

    let mut spv_opts = naga::back::spv::Options::default();
    spv_opts.lang_version = (1, 3);
    naga::back::spv::write_vec(&module, &info, &spv_opts, None)
        .map_err(|e| format!("SPIR-V codegen error: {:?}", e))
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct DepthKeysPushConstants {
    count: u32,
    padded_count: u32,
    sort_back_to_front: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct BitonicPushConstants {
    stage_k: u32,
    substep_j: u32,
    padded_count: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct GpuSortEntry {
    key: u32,
    index: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplatSortTask {
    pub task_id: String,
    pub camera_position_ecef: [f64; 3],
    #[serde(default)]
    pub splat_positions: Vec<[f32; 3]>,
    #[serde(default)]
    pub splat_positions_ecef: Option<Vec<[f64; 3]>>,
    #[serde(default)]
    pub sort_back_to_front: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind")]
pub enum ComputeBackendKind {
    VulkanAsh {
        device_name: String,
        device_type: String,
        api_version: String,
    },
    CpuFallback {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplatSortResult {
    pub task_id: String,
    pub sorted_indices: Vec<u32>,
    pub execution_time_us: u64,
    pub backend_used: ComputeBackendKind,
    pub device_name: String,
}

struct VulkanComputeContext {
    _entry: ash::Entry,
    instance: ash::Instance,
    physical_device: vk::PhysicalDevice,
    mem_properties: vk::PhysicalDeviceMemoryProperties,
    device: ash::Device,
    compute_queue: vk::Queue,
    command_pool: vk::CommandPool,
    pipeline_cache: vk::PipelineCache,
    pipeline_cache_path: Option<PathBuf>,
    descriptor_set_layout: vk::DescriptorSetLayout,
    descriptor_pool: vk::DescriptorPool,
    pipeline_layout: vk::PipelineLayout,
    depth_keys_shader: vk::ShaderModule,
    bitonic_shader: vk::ShaderModule,
    depth_keys_pipeline: vk::Pipeline,
    bitonic_pipeline: vk::Pipeline,
    device_name: String,
    device_type: String,
    api_version: String,
}

impl VulkanComputeContext {
    fn try_init(pipeline_cache_path: Option<PathBuf>) -> Result<Self, String> {
        let selected_index = std::env::var("LEMURIA_GPU_INDEX")
            .ok()
            .map(|value| value.parse::<usize>())
            .transpose()
            .map_err(|_| {
                "LEMURIA_GPU_INDEX must be a nonnegative Vulkan adapter index".to_owned()
            })?;
        let depth_spv = compile_wgsl_to_spirv(WGSL_SPLAT_DEPTH_KEYS)?;
        let bitonic_spv = compile_wgsl_to_spirv(WGSL_BITONIC_SORT_STEP)?;

        let entry = unsafe { ash::Entry::load() }
            .map_err(|e| format!("Failed to load Vulkan loader: {}", e))?;

        let app_name = c"atlantis_ash_compute";
        let engine_name = c"kuroshio_gyre";
        let app_info = vk::ApplicationInfo::default()
            .application_name(app_name)
            .application_version(vk::make_api_version(0, 0, 2, 0))
            .engine_name(engine_name)
            .engine_version(vk::make_api_version(0, 0, 2, 0))
            .api_version(vk::API_VERSION_1_1);

        let create_info = vk::InstanceCreateInfo::default().application_info(&app_info);
        let instance = unsafe { entry.create_instance(&create_info, None) }
            .map_err(|e| format!("vkCreateInstance failed: {:?}", e))?;

        let pdevices = unsafe { instance.enumerate_physical_devices() }.map_err(|e| {
            unsafe { instance.destroy_instance(None) };
            format!("vkEnumeratePhysicalDevices failed: {:?}", e)
        })?;

        if pdevices.is_empty() {
            unsafe { instance.destroy_instance(None) };
            return Err("No Vulkan physical devices enumerated".to_string());
        }

        // Pick best physical device with a COMPUTE queue family
        let mut best: Option<(i32, vk::PhysicalDevice, u32, vk::PhysicalDeviceProperties)> = None;
        for (index, pd) in pdevices.into_iter().enumerate() {
            if selected_index.is_some_and(|selected| selected != index) {
                continue;
            }
            let props = unsafe { instance.get_physical_device_properties(pd) };
            let qfamilies = unsafe { instance.get_physical_device_queue_family_properties(pd) };
            let compute_qfi = qfamilies
                .iter()
                .enumerate()
                .find(|(_, q)| q.queue_flags.contains(vk::QueueFlags::COMPUTE))
                .map(|(idx, _)| idx as u32);

            if let Some(qfi) = compute_qfi {
                let score = match props.device_type {
                    vk::PhysicalDeviceType::DISCRETE_GPU => 40,
                    vk::PhysicalDeviceType::INTEGRATED_GPU => 30,
                    vk::PhysicalDeviceType::VIRTUAL_GPU => 20,
                    vk::PhysicalDeviceType::CPU => 10,
                    _ => 5,
                };
                if best.as_ref().map(|b| score > b.0).unwrap_or(true) {
                    best = Some((score, pd, qfi, props));
                }
            }
        }

        let Some((_, physical_device, queue_family_index, props)) = best else {
            unsafe { instance.destroy_instance(None) };
            return Err(match selected_index {
                Some(index) => format!("Vulkan adapter {index} is absent or has no compute queue"),
                None => "No Vulkan physical device exposes a COMPUTE queue".into(),
            });
        };

        let device_name = unsafe { CStr::from_ptr(props.device_name.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let device_type = format!("{:?}", props.device_type);
        let api_version = format!(
            "{}.{}.{}",
            vk::api_version_major(props.api_version),
            vk::api_version_minor(props.api_version),
            vk::api_version_patch(props.api_version)
        );
        let mem_properties =
            unsafe { instance.get_physical_device_memory_properties(physical_device) };

        let queue_priorities = [1.0f32];
        let queue_info = vk::DeviceQueueCreateInfo::default()
            .queue_family_index(queue_family_index)
            .queue_priorities(&queue_priorities);
        let device_info =
            vk::DeviceCreateInfo::default().queue_create_infos(std::slice::from_ref(&queue_info));

        let device = unsafe { instance.create_device(physical_device, &device_info, None) }
            .map_err(|e| {
                unsafe { instance.destroy_instance(None) };
                format!("vkCreateDevice failed: {:?}", e)
            })?;

        let compute_queue = unsafe { device.get_device_queue(queue_family_index, 0) };

        let pool_info = vk::CommandPoolCreateInfo::default()
            .queue_family_index(queue_family_index)
            .flags(vk::CommandPoolCreateFlags::RESET_COMMAND_BUFFER);
        let command_pool = unsafe { device.create_command_pool(&pool_info, None) }
            .map_err(|e| format!("vkCreateCommandPool failed: {:?}", e))?;

        let initial_cache_bytes = pipeline_cache_path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .unwrap_or_default();
        let cache_info = vk::PipelineCacheCreateInfo::default().initial_data(&initial_cache_bytes);
        let pipeline_cache = unsafe { device.create_pipeline_cache(&cache_info, None) }
            .map_err(|e| format!("vkCreatePipelineCache failed: {:?}", e))?;

        let bindings = [
            vk::DescriptorSetLayoutBinding::default()
                .binding(0)
                .descriptor_type(vk::DescriptorType::STORAGE_BUFFER)
                .descriptor_count(1)
                .stage_flags(vk::ShaderStageFlags::COMPUTE),
            vk::DescriptorSetLayoutBinding::default()
                .binding(1)
                .descriptor_type(vk::DescriptorType::STORAGE_BUFFER)
                .descriptor_count(1)
                .stage_flags(vk::ShaderStageFlags::COMPUTE),
        ];
        let dsl_info = vk::DescriptorSetLayoutCreateInfo::default().bindings(&bindings);
        let descriptor_set_layout = unsafe { device.create_descriptor_set_layout(&dsl_info, None) }
            .map_err(|e| format!("vkCreateDescriptorSetLayout failed: {:?}", e))?;

        let pool_sizes = [vk::DescriptorPoolSize::default()
            .ty(vk::DescriptorType::STORAGE_BUFFER)
            .descriptor_count(8)];
        let dp_info = vk::DescriptorPoolCreateInfo::default()
            .max_sets(4)
            .pool_sizes(&pool_sizes)
            .flags(vk::DescriptorPoolCreateFlags::FREE_DESCRIPTOR_SET);
        let descriptor_pool = unsafe { device.create_descriptor_pool(&dp_info, None) }
            .map_err(|e| format!("vkCreateDescriptorPool failed: {:?}", e))?;

        let push_constant_range = vk::PushConstantRange::default()
            .stage_flags(vk::ShaderStageFlags::COMPUTE)
            .offset(0)
            .size(16);
        let pl_info = vk::PipelineLayoutCreateInfo::default()
            .set_layouts(std::slice::from_ref(&descriptor_set_layout))
            .push_constant_ranges(std::slice::from_ref(&push_constant_range));
        let pipeline_layout = unsafe { device.create_pipeline_layout(&pl_info, None) }
            .map_err(|e| format!("vkCreatePipelineLayout failed: {:?}", e))?;

        let depth_sm_info = vk::ShaderModuleCreateInfo::default().code(&depth_spv);
        let depth_keys_shader = unsafe { device.create_shader_module(&depth_sm_info, None) }
            .map_err(|e| format!("depth shader module failed: {:?}", e))?;

        let bitonic_sm_info = vk::ShaderModuleCreateInfo::default().code(&bitonic_spv);
        let bitonic_shader = unsafe { device.create_shader_module(&bitonic_sm_info, None) }
            .map_err(|e| format!("bitonic shader module failed: {:?}", e))?;

        let entry_name = c"main";
        let pipe_infos = [
            vk::ComputePipelineCreateInfo::default()
                .stage(
                    vk::PipelineShaderStageCreateInfo::default()
                        .stage(vk::ShaderStageFlags::COMPUTE)
                        .module(depth_keys_shader)
                        .name(entry_name),
                )
                .layout(pipeline_layout),
            vk::ComputePipelineCreateInfo::default()
                .stage(
                    vk::PipelineShaderStageCreateInfo::default()
                        .stage(vk::ShaderStageFlags::COMPUTE)
                        .module(bitonic_shader)
                        .name(entry_name),
                )
                .layout(pipeline_layout),
        ];

        let pipelines =
            unsafe { device.create_compute_pipelines(pipeline_cache, &pipe_infos, None) }
                .map_err(|(_, e)| format!("vkCreateComputePipelines failed: {:?}", e))?;

        if let Some(ref cache_path) = pipeline_cache_path {
            if let Ok(bytes) = unsafe { device.get_pipeline_cache_data(pipeline_cache) } {
                if let Some(parent) = cache_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(cache_path, bytes);
            }
        }

        Ok(Self {
            _entry: entry,
            instance,
            physical_device,
            mem_properties,
            device,
            compute_queue,
            command_pool,
            pipeline_cache,
            pipeline_cache_path,
            descriptor_set_layout,
            descriptor_pool,
            pipeline_layout,
            depth_keys_shader,
            bitonic_shader,
            depth_keys_pipeline: pipelines[0],
            bitonic_pipeline: pipelines[1],
            device_name,
            device_type,
            api_version,
        })
    }

    fn find_memory_type(
        &self,
        type_filter: u32,
        properties: vk::MemoryPropertyFlags,
    ) -> Option<u32> {
        for i in 0..self.mem_properties.memory_type_count {
            let mem_type = self.mem_properties.memory_types[i as usize];
            if (type_filter & (1 << i)) != 0 && mem_type.property_flags.contains(properties) {
                return Some(i);
            }
        }
        None
    }

    fn create_host_buffer(
        &self,
        size: vk::DeviceSize,
        usage: vk::BufferUsageFlags,
    ) -> Result<(vk::Buffer, vk::DeviceMemory), String> {
        let buf_info = vk::BufferCreateInfo::default()
            .size(size.max(16))
            .usage(usage)
            .sharing_mode(vk::SharingMode::EXCLUSIVE);
        let buffer = unsafe { self.device.create_buffer(&buf_info, None) }
            .map_err(|e| format!("vkCreateBuffer failed: {:?}", e))?;
        let reqs = unsafe { self.device.get_buffer_memory_requirements(buffer) };
        let mem_type_idx = self
            .find_memory_type(
                reqs.memory_type_bits,
                vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT,
            )
            .ok_or_else(|| {
                unsafe { self.device.destroy_buffer(buffer, None) };
                "No HOST_VISIBLE | HOST_COHERENT Vulkan memory type available".to_string()
            })?;

        let alloc_info = vk::MemoryAllocateInfo::default()
            .allocation_size(reqs.size)
            .memory_type_index(mem_type_idx);
        let memory = unsafe { self.device.allocate_memory(&alloc_info, None) }.map_err(|e| {
            unsafe { self.device.destroy_buffer(buffer, None) };
            format!("vkAllocateMemory failed: {:?}", e)
        })?;

        if let Err(e) = unsafe { self.device.bind_buffer_memory(buffer, memory, 0) } {
            unsafe {
                self.device.destroy_buffer(buffer, None);
                self.device.free_memory(memory, None);
            }
            return Err(format!("vkBindBufferMemory failed: {:?}", e));
        }

        Ok((buffer, memory))
    }

    fn dispatch_gpu_sort(
        &self,
        rel_positions: &[[f32; 4]],
        sort_back_to_front: bool,
    ) -> Result<Vec<u32>, String> {
        let count = rel_positions.len();
        if count == 0 {
            return Ok(Vec::new());
        }

        let padded_len = count.next_power_of_two().max(64);
        let pos_bytes = (padded_len * std::mem::size_of::<[f32; 4]>()) as vk::DeviceSize;
        let entry_bytes = (padded_len * std::mem::size_of::<GpuSortEntry>()) as vk::DeviceSize;

        let (pos_buf, pos_mem) =
            self.create_host_buffer(pos_bytes, vk::BufferUsageFlags::STORAGE_BUFFER)?;
        let (ent_buf, ent_mem) =
            match self.create_host_buffer(entry_bytes, vk::BufferUsageFlags::STORAGE_BUFFER) {
                Ok(v) => v,
                Err(e) => {
                    unsafe {
                        self.device.destroy_buffer(pos_buf, None);
                        self.device.free_memory(pos_mem, None);
                    }
                    return Err(e);
                }
            };

        // Upload relative positions into pos_mem
        unsafe {
            let ptr = self
                .device
                .map_memory(pos_mem, 0, pos_bytes, vk::MemoryMapFlags::empty())
                .map_err(|e| format!("vkMapMemory pos failed: {:?}", e))?;
            let dst = std::slice::from_raw_parts_mut(ptr as *mut [f32; 4], padded_len);
            dst[..count].copy_from_slice(rel_positions);
            for slot in &mut dst[count..padded_len] {
                *slot = [0.0, 0.0, 0.0, 0.0];
            }
            self.device.unmap_memory(pos_mem);
        }

        // Allocate descriptor set and update bindings
        let alloc_ds = vk::DescriptorSetAllocateInfo::default()
            .descriptor_pool(self.descriptor_pool)
            .set_layouts(std::slice::from_ref(&self.descriptor_set_layout));
        let desc_sets = unsafe { self.device.allocate_descriptor_sets(&alloc_ds) }
            .map_err(|e| format!("vkAllocateDescriptorSets failed: {:?}", e))?;
        let desc_set = desc_sets[0];

        let pos_info = [vk::DescriptorBufferInfo::default()
            .buffer(pos_buf)
            .offset(0)
            .range(pos_bytes)];
        let ent_info = [vk::DescriptorBufferInfo::default()
            .buffer(ent_buf)
            .offset(0)
            .range(entry_bytes)];
        let writes = [
            vk::WriteDescriptorSet::default()
                .dst_set(desc_set)
                .dst_binding(0)
                .descriptor_type(vk::DescriptorType::STORAGE_BUFFER)
                .buffer_info(&pos_info),
            vk::WriteDescriptorSet::default()
                .dst_set(desc_set)
                .dst_binding(1)
                .descriptor_type(vk::DescriptorType::STORAGE_BUFFER)
                .buffer_info(&ent_info),
        ];
        unsafe { self.device.update_descriptor_sets(&writes, &[]) };

        let cb_alloc = vk::CommandBufferAllocateInfo::default()
            .command_pool(self.command_pool)
            .level(vk::CommandBufferLevel::PRIMARY)
            .command_buffer_count(1);
        let cbs = unsafe { self.device.allocate_command_buffers(&cb_alloc) }
            .map_err(|e| format!("vkAllocateCommandBuffers failed: {:?}", e))?;
        let cb = cbs[0];

        let begin_info = vk::CommandBufferBeginInfo::default()
            .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT);
        unsafe { self.device.begin_command_buffer(cb, &begin_info) }
            .map_err(|e| format!("vkBeginCommandBuffer failed: {:?}", e))?;

        let groups = (padded_len as u32) / 64;
        let run_full_gpu_bitonic = count <= 65_536;

        unsafe {
            self.device.cmd_bind_descriptor_sets(
                cb,
                vk::PipelineBindPoint::COMPUTE,
                self.pipeline_layout,
                0,
                &[desc_set],
                &[],
            );

            // Stage 1: Depth key projection
            self.device.cmd_bind_pipeline(
                cb,
                vk::PipelineBindPoint::COMPUTE,
                self.depth_keys_pipeline,
            );
            let depth_pc = DepthKeysPushConstants {
                count: count as u32,
                padded_count: padded_len as u32,
                sort_back_to_front: u32::from(sort_back_to_front),
                _pad: 0,
            };
            self.device.cmd_push_constants(
                cb,
                self.pipeline_layout,
                vk::ShaderStageFlags::COMPUTE,
                0,
                bytemuck::bytes_of(&depth_pc),
            );
            self.device.cmd_dispatch(cb, groups, 1, 1);

            let mem_barrier = vk::MemoryBarrier::default()
                .src_access_mask(vk::AccessFlags::SHADER_WRITE)
                .dst_access_mask(vk::AccessFlags::SHADER_READ | vk::AccessFlags::SHADER_WRITE);

            if run_full_gpu_bitonic {
                self.device.cmd_bind_pipeline(
                    cb,
                    vk::PipelineBindPoint::COMPUTE,
                    self.bitonic_pipeline,
                );
                let mut k = 2usize;
                while k <= padded_len {
                    let mut j = k / 2;
                    while j >= 1 {
                        self.device.cmd_pipeline_barrier(
                            cb,
                            vk::PipelineStageFlags::COMPUTE_SHADER,
                            vk::PipelineStageFlags::COMPUTE_SHADER,
                            vk::DependencyFlags::empty(),
                            std::slice::from_ref(&mem_barrier),
                            &[],
                            &[],
                        );
                        let sort_pc = BitonicPushConstants {
                            stage_k: k as u32,
                            substep_j: j as u32,
                            padded_count: padded_len as u32,
                            _pad: 0,
                        };
                        self.device.cmd_push_constants(
                            cb,
                            self.pipeline_layout,
                            vk::ShaderStageFlags::COMPUTE,
                            0,
                            bytemuck::bytes_of(&sort_pc),
                        );
                        self.device.cmd_dispatch(cb, groups, 1, 1);
                        j /= 2;
                    }
                    k *= 2;
                }
            }

            // Host readback barrier
            let host_barrier = vk::MemoryBarrier::default()
                .src_access_mask(vk::AccessFlags::SHADER_WRITE)
                .dst_access_mask(vk::AccessFlags::HOST_READ);
            self.device.cmd_pipeline_barrier(
                cb,
                vk::PipelineStageFlags::COMPUTE_SHADER,
                vk::PipelineStageFlags::HOST,
                vk::DependencyFlags::empty(),
                std::slice::from_ref(&host_barrier),
                &[],
                &[],
            );
            self.device
                .end_command_buffer(cb)
                .map_err(|e| format!("vkEndCommandBuffer failed: {:?}", e))?;
        }

        let fence = unsafe {
            self.device
                .create_fence(&vk::FenceCreateInfo::default(), None)
        }
        .map_err(|e| format!("vkCreateFence failed: {:?}", e))?;
        let submit = vk::SubmitInfo::default().command_buffers(std::slice::from_ref(&cb));
        unsafe {
            self.device
                .queue_submit(self.compute_queue, &[submit], fence)
                .map_err(|e| format!("vkQueueSubmit failed: {:?}", e))?;
            self.device
                .wait_for_fences(&[fence], true, 10_000_000_000)
                .map_err(|e| format!("vkWaitForFences failed: {:?}", e))?;
            self.device.destroy_fence(fence, None);
        }

        // Read back sorted (or GPU-keyed for >65k) entries
        let mut entries_out = vec![GpuSortEntry::zeroed(); count];
        unsafe {
            let ptr = self
                .device
                .map_memory(ent_mem, 0, entry_bytes, vk::MemoryMapFlags::empty())
                .map_err(|e| format!("vkMapMemory ent failed: {:?}", e))?;
            let src = std::slice::from_raw_parts(ptr as *const GpuSortEntry, count);
            entries_out.copy_from_slice(src);
            self.device.unmap_memory(ent_mem);

            let _ = self
                .device
                .free_descriptor_sets(self.descriptor_pool, &[desc_set]);
            self.device.free_command_buffers(self.command_pool, &[cb]);
            self.device.destroy_buffer(pos_buf, None);
            self.device.free_memory(pos_mem, None);
            self.device.destroy_buffer(ent_buf, None);
            self.device.free_memory(ent_mem, None);
        }

        if run_full_gpu_bitonic {
            Ok(entries_out.into_iter().map(|e| e.index).collect())
        } else {
            let mut pairs: Vec<(u32, u32)> =
                entries_out.into_iter().map(|e| (e.index, e.key)).collect();
            lsd_radix_sort_pairs(&mut pairs);
            Ok(pairs.into_iter().map(|(idx, _)| idx).collect())
        }
    }
}

impl Drop for VulkanComputeContext {
    fn drop(&mut self) {
        unsafe {
            let _ = self.device.device_wait_idle();
            if let Some(ref cache_path) = self.pipeline_cache_path {
                if let Ok(bytes) = self.device.get_pipeline_cache_data(self.pipeline_cache) {
                    let _ = std::fs::write(cache_path, bytes);
                }
            }
            self.device.destroy_pipeline(self.depth_keys_pipeline, None);
            self.device.destroy_pipeline(self.bitonic_pipeline, None);
            self.device
                .destroy_shader_module(self.depth_keys_shader, None);
            self.device.destroy_shader_module(self.bitonic_shader, None);
            self.device
                .destroy_pipeline_layout(self.pipeline_layout, None);
            self.device
                .destroy_descriptor_pool(self.descriptor_pool, None);
            self.device
                .destroy_descriptor_set_layout(self.descriptor_set_layout, None);
            self.device
                .destroy_pipeline_cache(self.pipeline_cache, None);
            self.device.destroy_command_pool(self.command_pool, None);
            self.device.destroy_device(None);
            self.instance.destroy_instance(None);
        }
        let _ = self.physical_device;
    }
}

fn lsd_radix_sort_pairs(keys: &mut Vec<(u32, u32)>) {
    if keys.len() <= 1 {
        return;
    }
    let mut temp = vec![(0u32, 0u32); keys.len()];
    for pass in 0..4 {
        let shift = pass * 8;
        let mut counts = [0usize; 256];
        for &(_, key) in keys.iter() {
            counts[((key >> shift) & 0xFF) as usize] += 1;
        }
        let mut offsets = [0usize; 256];
        let mut acc = 0usize;
        for i in 0..256 {
            offsets[i] = acc;
            acc += counts[i];
        }
        for &item in keys.iter() {
            let bucket = ((item.1 >> shift) & 0xFF) as usize;
            temp[offsets[bucket]] = item;
            offsets[bucket] += 1;
        }
        std::mem::swap(keys, &mut temp);
    }
}

/// Headless Vulkan compute manager designed for Atlantis Pi & workstation edge nodes.
pub struct AshVulkanEdgeCompute {
    vulkan: Option<VulkanComputeContext>,
    backend_kind: ComputeBackendKind,
}

impl AshVulkanEdgeCompute {
    /// Initializes real headless Vulkan compute via `ash`, falling back to CPU only when no
    /// usable Vulkan compute device/ICD exists.
    pub fn new(pipeline_cache_path: Option<PathBuf>) -> Self {
        match VulkanComputeContext::try_init(pipeline_cache_path) {
            Ok(ctx) => {
                let backend_kind = ComputeBackendKind::VulkanAsh {
                    device_name: ctx.device_name.clone(),
                    device_type: ctx.device_type.clone(),
                    api_version: ctx.api_version.clone(),
                };
                Self {
                    vulkan: Some(ctx),
                    backend_kind,
                }
            }
            Err(reason) => Self {
                vulkan: None,
                backend_kind: ComputeBackendKind::CpuFallback { reason },
            },
        }
    }

    pub fn backend_kind(&self) -> &ComputeBackendKind {
        &self.backend_kind
    }

    pub fn is_vulkan_active(&self) -> bool {
        self.vulkan.is_some()
    }

    pub fn device_name(&self) -> &str {
        match &self.backend_kind {
            ComputeBackendKind::VulkanAsh { device_name, .. } => device_name.as_str(),
            ComputeBackendKind::CpuFallback { .. } => "CPU LSD Radix Fallback",
        }
    }

    pub fn default_cache_path() -> PathBuf {
        let base = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".cache")))
            .unwrap_or_else(std::env::temp_dir);
        let name = std::env::var("LEMURIA_GPU_INDEX")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .map(|index| format!("ash_vulkan_pipeline_{index}.cache"))
            .unwrap_or_else(|| "ash_vulkan_pipeline.cache".to_owned());
        base.join("kuroshio").join(name)
    }

    /// Computes camera-relative `f32` coordinates (from either `f64` ECEF or pre-relative `f32`)
    /// and sorts splat indices on the Vulkan compute queue (or CPU fallback).
    pub fn execute_radix_sort(&self, task: SplatSortTask) -> SplatSortResult {
        let start = std::time::Instant::now();
        let cam = task.camera_position_ecef;

        let rel_positions: Vec<[f32; 4]> = if let Some(ref ecef_pts) = task.splat_positions_ecef {
            ecef_pts
                .iter()
                .map(|p| {
                    [
                        (p[0] - cam[0]) as f32,
                        (p[1] - cam[1]) as f32,
                        (p[2] - cam[2]) as f32,
                        0.0,
                    ]
                })
                .collect()
        } else {
            task.splat_positions
                .iter()
                .map(|p| {
                    [
                        (cam[0] - p[0] as f64) as f32,
                        (cam[1] - p[1] as f64) as f32,
                        (cam[2] - p[2] as f64) as f32,
                        0.0,
                    ]
                })
                .collect()
        };

        let mut backend_used = self.backend_kind.clone();
        let sorted_indices = if let Some(ref vk_ctx) = self.vulkan {
            match vk_ctx.dispatch_gpu_sort(&rel_positions, task.sort_back_to_front) {
                Ok(indices) => indices,
                Err(err) => {
                    backend_used = ComputeBackendKind::CpuFallback { reason: err };
                    Self::cpu_sort_rel(&rel_positions, task.sort_back_to_front)
                }
            }
        } else {
            Self::cpu_sort_rel(&rel_positions, task.sort_back_to_front)
        };

        let execution_time_us = start.elapsed().as_micros() as u64;
        let device_name = match &backend_used {
            ComputeBackendKind::VulkanAsh { device_name, .. } => device_name.clone(),
            ComputeBackendKind::CpuFallback { .. } => "CPU LSD Radix Fallback".to_string(),
        };

        SplatSortResult {
            task_id: task.task_id,
            sorted_indices,
            execution_time_us,
            backend_used,
            device_name,
        }
    }

    pub fn cpu_sort_rel(rel_positions: &[[f32; 4]], sort_back_to_front: bool) -> Vec<u32> {
        let mut keys: Vec<(u32, u32)> = rel_positions
            .iter()
            .enumerate()
            .map(|(idx, p)| {
                let d_sq = p[0] * p[0] + p[1] * p[1] + p[2] * p[2];
                let bits = d_sq.to_bits() >> 1;
                let key = if sort_back_to_front {
                    0x7FFF_FFFFu32 - bits
                } else {
                    bits
                };
                (idx as u32, key)
            })
            .collect();
        lsd_radix_sort_pairs(&mut keys);
        keys.into_iter().map(|(idx, _)| idx).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wgsl_compiles_to_valid_spirv() {
        let depth_spv = compile_wgsl_to_spirv(WGSL_SPLAT_DEPTH_KEYS).expect("depth WGSL -> SPIR-V");
        let bitonic_spv =
            compile_wgsl_to_spirv(WGSL_BITONIC_SORT_STEP).expect("bitonic WGSL -> SPIR-V");
        assert!(!depth_spv.is_empty());
        assert!(!bitonic_spv.is_empty());
        assert_eq!(depth_spv[0], 0x0723_0203);
        assert_eq!(bitonic_spv[0], 0x0723_0203);
    }

    #[test]
    fn test_ash_vulkan_gpu_sort_matches_cpu_reference() {
        let compute = AshVulkanEdgeCompute::new(None);
        // GitHub-hosted runners (and many CI images) lack a usable Vulkan ICD.
        // Keep this as a real GPU regression on Triton; skip soft when unavailable.
        if !compute.is_vulkan_active() {
            eprintln!(
                "skipping VulkanAsh GPU sort test; backend={:?}",
                compute.backend_kind()
            );
            return;
        }

        let cam = [6_378_137.0, 1200.0, -450.0];
        let mut ecef_pts = Vec::with_capacity(2048);
        for i in 0..2048usize {
            // Deterministic pseudo-random offsets
            let hash = ((i as u64).wrapping_mul(6364136223846793005).wrapping_add(1)) >> 32;
            let dx = ((hash % 1000) as f64) - 500.0;
            let dy = (((hash / 7) % 1000) as f64) - 500.0;
            let dz = (((hash / 13) % 1000) as f64) - 500.0;
            ecef_pts.push([cam[0] + dx, cam[1] + dy, cam[2] + dz]);
        }

        // 1. Ascending (front-to-back)
        let res_asc = compute.execute_radix_sort(SplatSortTask {
            task_id: "gpu_asc".into(),
            camera_position_ecef: cam,
            splat_positions: Vec::new(),
            splat_positions_ecef: Some(ecef_pts.clone()),
            sort_back_to_front: false,
        });
        assert!(matches!(
            res_asc.backend_used,
            ComputeBackendKind::VulkanAsh { .. }
        ));
        assert_eq!(res_asc.sorted_indices.len(), 2048);

        let mut prev_d2 = -1.0f64;
        for &idx in &res_asc.sorted_indices {
            let p = ecef_pts[idx as usize];
            let d2 = (p[0] - cam[0]).powi(2) + (p[1] - cam[1]).powi(2) + (p[2] - cam[2]).powi(2);
            assert!(
                d2 + 1e-4 >= prev_d2,
                "Ascending GPU sort out of order at idx {}",
                idx
            );
            prev_d2 = d2;
        }

        // 2. Descending (back-to-front)
        let res_desc = compute.execute_radix_sort(SplatSortTask {
            task_id: "gpu_desc".into(),
            camera_position_ecef: cam,
            splat_positions: Vec::new(),
            splat_positions_ecef: Some(ecef_pts.clone()),
            sort_back_to_front: true,
        });
        assert_eq!(res_desc.sorted_indices.len(), 2048);

        let mut prev_desc_d2 = f64::MAX;
        for &idx in &res_desc.sorted_indices {
            let p = ecef_pts[idx as usize];
            let d2 = (p[0] - cam[0]).powi(2) + (p[1] - cam[1]).powi(2) + (p[2] - cam[2]).powi(2);
            assert!(
                d2 <= prev_desc_d2 + 1e-4,
                "Descending GPU sort out of order at idx {}",
                idx
            );
            prev_desc_d2 = d2;
        }
    }
}
