The portable ML-KEM implementation comes from [mlkem-native v2.1.0](https://github.com/pq-code-package/mlkem-native/tree/4d69d6b0358e678e3a694ea1bb8404a41770f68e). The upstream files were copied without modifications.

To reproduce the import from that revision, copy `LICENSE`, `mlkem/README.md`, `mlkem/mlkem_native{.c,.h,_config.h}`, all files directly in `mlkem/src/`, and the C sources and headers directly in `mlkem/src/fips202/`, preserving the directory layout. Architecture-specific subdirectories are omitted.
