// Fake of the three engine functions ios/ZcashFfiModule.swift calls. The signatures
// come from the real header, which this file includes, so a drift between header and
// bridge fails to compile. Replies are scripted by the test.
#include <stdlib.h>
#include <string.h>

#include "zcash_ffi_mobile.h"
#include "fake_ffi.h"

static int scripted_status = 0;
static char *scripted_out = NULL;
static char last_arg[256];
static const char *last_function = "";
static int free_count = 0;
static int live_strings = 0;

void fake_ffi_script(int status, const char *out) {
  scripted_status = status;
  free(scripted_out);
  scripted_out = out ? strdup(out) : NULL;
}

const char *fake_ffi_last_arg(void) { return last_arg; }
const char *fake_ffi_last_function(void) { return last_function; }
int fake_ffi_free_count(void) { return free_count; }
int fake_ffi_live_strings(void) { return live_strings; }

void fake_ffi_reset(void) {
  scripted_status = 0;
  free(scripted_out);
  scripted_out = NULL;
  last_arg[0] = 0;
  last_function = "";
  free_count = 0;
  live_strings = 0;
}

static int reply(const char *function, const char *arg, char **out) {
  last_function = function;
  strncpy(last_arg, arg ? arg : "", sizeof(last_arg) - 1);
  last_arg[sizeof(last_arg) - 1] = 0;
  // Like the engine: nothing is written for a null argument, a string otherwise.
  if (arg == NULL || out == NULL) return ZCASH_ERR_NULL_ARG;
  *out = scripted_out ? strdup(scripted_out) : NULL;
  if (*out) live_strings++;
  return scripted_status;
}

int zcash_orchard_address_from_ufvk(const char *ufvk, char **out) {
  return reply("zcash_orchard_address_from_ufvk", ufvk, out);
}

int zcash_get_chain_tip(const char *grpc_url, char **out) {
  return reply("zcash_get_chain_tip", grpc_url, out);
}

void zcash_string_free(char *s) {
  if (!s) return;
  free_count++;
  live_strings--;
  free(s);
}
