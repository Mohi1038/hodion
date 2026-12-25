# Google OSS-Fuzz Integration Package (`fuzz/oss-fuzz/`)

Ready-to-submit configuration for onboarding **HODION** onto [Google OSS-Fuzz](https://github.com/google/oss-fuzz) (free 24/7 continuous `libFuzzer` + AddressSanitizer fuzzing for open-source projects).

## Files

- `project.yaml` — OSS-Fuzz metadata (`language: rust`, `libfuzzer`, `address`).
- `Dockerfile` — Uses `gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04` and clones `Mohi1038/hodion`.
- `build.sh` — Builds and copies all 6 `cargo-fuzz` targets (`peer_id_hex`, `lan_beacon`, `stun_codec`, `punch_probe`, `relay_frame`, `redundant_frame`) into `$OUT`.

## Onboarding Steps

1. Fork and clone `https://github.com/google/oss-fuzz`.
2. Copy this directory into `projects/hodion/`:
   ```bash
   mkdir -p /path/to/oss-fuzz/projects/hodion
   cp fuzz/oss-fuzz/project.yaml fuzz/oss-fuzz/Dockerfile fuzz/oss-fuzz/build.sh \
     /path/to/oss-fuzz/projects/hodion/
   ```
3. Replace `<your-email@example.com>` in `projects/hodion/project.yaml` with the maintainer email linked to your Google account (used for OSS-Fuzz crash reports and dashboard access).
4. Test the build and one target locally (requires Docker):
   ```bash
   cd /path/to/oss-fuzz
   python3 infra/helper.py build_image hodion
   python3 infra/helper.py build_fuzzers --sanitizer=address hodion
   python3 infra/helper.py run_fuzzer hodion relay_frame -- -max_total_time=15
   ```
5. Open a pull request against `google/oss-fuzz` adding `projects/hodion/` (`project.yaml`, `Dockerfile`, `build.sh`).
