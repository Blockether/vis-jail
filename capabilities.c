#include "visjail.h"

int
visjail_abi_version(void)
{
  return VISJAIL_ABI_VERSION;
}

const char *
visjail_capabilities(void)
{
#if defined(_WIN32)
  return "{\"platform\":\"windows\",\"profile\":\"copy-in\","
         "\"policy_fields\":[\"staged_app\",\"private_work\",\"private_tmp\",\"host_grant\",\"network_off\"]}";
#elif defined(__APPLE__)
  return "{\"platform\":\"darwin\",\"profile\":\"live-path\","
         "\"policy_fields\":[\"seatbelt_profile\",\"owner_mark\",\"unconfined\"]}";
#elif defined(__linux__)
  const char *fields = "{\"platform\":\"linux\",\"profile\":\"live-path\","
                       "\"policy_fields\":[\"bubblewrap_argv\",\"proxy_port\",\"inbound_port\",\"unconfined\"]}";
  const char *scoped = "{\"platform\":\"linux\",\"profile\":\"live-path\","
                       "\"policy_fields\":[\"bubblewrap_argv\",\"proxy_port\",\"inbound_port\","
                       "\"unconfined\",\"signal_scope\"]}";
  return visjail_signal_scoped() ? scoped : fields;
#else
#error Unsupported vis-jail platform
#endif
}
