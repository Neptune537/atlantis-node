# On-device image-to-3D (TripoSR ONNX)

Atlantis `ash_compute_daemon` can run local single-image → `.glb` jobs behind the
optional Cargo feature `image-to-3d`. Heavy / hero quality still escalates through
`OlympusSeedEndpoint` when `OLYMPUS_OFFLOAD_URL` points at a **manually started**
Colab notebook or other live endpoint. Do **not** use Terraform for this path.

## Endpoint

- `POST /api/v1/compute/image-to-3d` (feature-gated)
- Health fields: `image_to_3d_enabled`, `image_to_3d_ov_device`, `dg1_detected`,
  `image_to_3d_weights_present`, `olympus_offload_url`

## Host artifacts (not in git)

| Artifact | Default path |
| :--- | :--- |
| TripoSR encoder ONNX | `/home/zero/data/model-vault/triposr-onnx/triposr_image_to_triplane.onnx` |
| TripoSR query ONNX | `/home/zero/data/model-vault/triposr-onnx/triposr_triplane_query.onnx` |
| ONNX Runtime dylib | `~/.local/lib/libonnxruntime.so` (or `ORT_DYLIB_PATH`) |

Override model dir with `ATLANTIS_3D_MODEL_DIR`.

Provenance used on this host: Hugging Face
`fernandotonon/QtMeshEditor-triposr-onnx` (`triposr_encoder.onnx` /
`triposr_decoder.onnx`), hard-linked to the Atlantis filenames above. Upstream
weights descend from `stabilityai/TripoSR` (MIT).

User-space ONNX Runtime: official `onnxruntime-linux-x64-1.22.0` extracted under
`~/.local/share/onnxruntime/current` and linked into `~/.local/lib/`. The Rust
`ort` crate is built **without** `api-22` EP auto-selection (vanilla ORT aborts on
empty `OrtEpDevice` lists). OpenVINO/OneDNN register only when host OpenVINO libs
exist or `ATLANTIS_3D_ENABLE_OPENVINO=1`; otherwise sessions use the built-in CPU
EP. TripoSR marching iso defaults to `25.0` (`ATLANTIS_3D_ISO_LEVEL`).

## Build / run

```sh
cargo test -p atlantis_pi_services --features image-to-3d
cargo build -p atlantis_pi_services --bin ash_compute_daemon --features image-to-3d
ORT_DYLIB_PATH=$HOME/.local/lib/libonnxruntime.so \
ATLANTIS_3D_MODEL_DIR=/home/zero/data/model-vault/triposr-onnx \
  ./target/debug/ash_compute_daemon
```

Mock inference (`mock_inference: true` in the request JSON) exercises the HTTP
path without loading the ~1.6 GB weights.
