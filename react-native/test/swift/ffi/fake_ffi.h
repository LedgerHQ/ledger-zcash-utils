#ifndef FAKE_FFI_H
#define FAKE_FFI_H

#include <stdint.h>

// Scan calls: the handle a successful start returns, and what cancel and free saw.
void fake_ffi_script_handle(uint64_t handle);
uint64_t fake_ffi_last_handle(void);
int fake_ffi_cancel_count(void);
int fake_ffi_handle_free_count(void);
void fake_ffi_reset_sync(void);
// Called inside zcash_sync_start before it returns, or NULL.
void fake_ffi_set_start_hook(void (*hook)(void));

// Block-height and transaction-details calls: the arguments the last call saw.
// A null network or key reads back as "<null>".
uint32_t fake_ffi_last_timestamp(void);
const char *fake_ffi_last_requests(void);
const char *fake_ffi_last_network(void);
const char *fake_ffi_last_ufvk(void);

// Scripted answer of the next engine call, and what the last call saw.
void fake_ffi_script(int status, const char *out);
const char *fake_ffi_last_arg(void);
const char *fake_ffi_last_function(void);
int fake_ffi_free_count(void);
int fake_ffi_live_strings(void);
void fake_ffi_reset(void);

#endif
