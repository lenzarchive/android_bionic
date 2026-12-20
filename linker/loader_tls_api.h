#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct LoaderTlsModule {
  size_t module_id;
  size_t epoch;
  size_t size;
  size_t alignment;
  const void* init_ptr;
  size_t init_size;
};

#ifdef __cplusplus
bool __loader_tls_module(size_t module_id, struct LoaderTlsModule* out);
}
#endif
