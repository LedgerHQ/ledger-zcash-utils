#ifndef FAKE_FFI_H
#define FAKE_FFI_H

// Scripted answer of the next engine call, and what the last call saw.
void fake_ffi_script(int status, const char *out);
const char *fake_ffi_last_arg(void);
const char *fake_ffi_last_function(void);
int fake_ffi_free_count(void);
int fake_ffi_live_strings(void);
void fake_ffi_reset(void);

#endif
