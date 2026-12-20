#include "linker_tls.h"

#include <mutex>
#include <vector>

#include "linker_soinfo.h"

namespace {

struct TlsEntry {
  bool used = false;
  TlsSegment segment;
  size_t epoch = 0;
};

std::mutex g_tls_mutex;
std::vector<TlsEntry> g_tls_entries;
size_t g_tls_epoch = 0;

constexpr size_t kMaxTlsAlignment = 4096;

}

bool __bionic_get_tls_segment(const ElfW(Phdr)* phdr_table, size_t phdr_count,
                              ElfW(Addr) load_bias, TlsSegment* out) {
  for (size_t i = 0; i < phdr_count; ++i) {
    const ElfW(Phdr)& phdr = phdr_table[i];
    if (phdr.p_type == PT_TLS) {
      *out = TlsSegment {
        phdr.p_memsz,
        phdr.p_align,
        reinterpret_cast<void*>(load_bias + phdr.p_vaddr),
        phdr.p_filesz,
      };
      return true;
    }
  }
  return false;
}

bool __bionic_check_tls_alignment(size_t* alignment) {
  if (*alignment == 0 || (*alignment & (*alignment - 1)) != 0) {
    return false;
  }
  if (*alignment > kMaxTlsAlignment) {
    *alignment = kMaxTlsAlignment;
  }
  return true;
}

void register_soinfo_tls(soinfo* si) {
  soinfo_tls* tls = si->get_tls();
  if (tls == nullptr || tls->module_id != kTlsUninitializedModuleId) {
    return;
  }
  std::lock_guard<std::mutex> lock(g_tls_mutex);
  size_t i = 0;
  while (i < g_tls_entries.size() && g_tls_entries[i].used) {
    ++i;
  }
  if (i == g_tls_entries.size()) {
    g_tls_entries.emplace_back();
  }
  TlsEntry& e = g_tls_entries[i];
  e.used = true;
  e.segment = tls->segment;
  e.epoch = ++g_tls_epoch;
  tls->module_id = i + 1;
}

void unregister_soinfo_tls(soinfo* si) {
  soinfo_tls* tls = si->get_tls();
  if (tls == nullptr || tls->module_id == kTlsUninitializedModuleId) {
    return;
  }
  std::lock_guard<std::mutex> lock(g_tls_mutex);
  size_t i = tls->module_id - 1;
  if (i < g_tls_entries.size()) {
    g_tls_entries[i] = TlsEntry();
  }
  tls->module_id = kTlsUninitializedModuleId;
}

bool __loader_tls_module(size_t module_id, LoaderTlsModule* out) {
  std::lock_guard<std::mutex> lock(g_tls_mutex);
  if (module_id == 0 || module_id > g_tls_entries.size()) {
    return false;
  }
  const TlsEntry& e = g_tls_entries[module_id - 1];
  if (!e.used) {
    return false;
  }
  out->module_id = module_id;
  out->epoch = e.epoch;
  out->size = e.segment.size;
  out->alignment = e.segment.alignment;
  out->init_ptr = e.segment.init_ptr;
  out->init_size = e.segment.init_size;
  return true;
}
