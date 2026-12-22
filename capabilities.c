#include "visjail.h"
#if defined(__linux__)
#include "landlock_jail.h"
#define NAMESPACE_FIELDS "\"namespace_leaf_no_tasks\",\"namespace_private_ipc\","
#endif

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
         "\"policy_fields\":[\"launch_ops\",\"pass_fds\",\"staged_app\",\"private_work\",\"private_tmp\",\"host_grant\",\"network_off\",\"proxy_port\"]}";
#elif defined(__APPLE__)
  return "{\"platform\":\"darwin\",\"profile\":\"live-path\","
         "\"policy_fields\":[\"launch_ops\",\"pass_fds\",\"seatbelt_profile\",\"owner_mark\",\"unconfined\"]}";
#elif defined(__linux__)
  const char *fields = "{\"platform\":\"linux\",\"profile\":\"live-path\","
                       "\"policy_fields\":[" NAMESPACE_FIELDS "\"launch_ops\",\"pass_fds\",\"namespace_argv\",\"exec_setup\",\"managed_wait\",\"background_status\",\"proxy_port\",\"inbound_port\",\"unconfined\"]}";
  const char *scoped = "{\"platform\":\"linux\",\"profile\":\"live-path\","
                       "\"policy_fields\":[" NAMESPACE_FIELDS "\"launch_ops\",\"pass_fds\",\"namespace_argv\",\"exec_setup\",\"managed_wait\",\"background_status\",\"proxy_port\",\"inbound_port\","
                       "\"unconfined\",\"signal_scope\"]}";
  const char *rootless = "{\"platform\":\"linux\",\"profile\":\"live-path\","
                         "\"policy_fields\":[" NAMESPACE_FIELDS "\"launch_ops\",\"pass_fds\",\"namespace_argv\",\"exec_setup\",\"managed_wait\",\"background_status\",\"proxy_port\",\"inbound_port\","
                         "\"unconfined\",\"landlock_profile\"]}";
  const char *rootless_scoped = "{\"platform\":\"linux\",\"profile\":\"live-path\","
                                "\"policy_fields\":[" NAMESPACE_FIELDS "\"launch_ops\",\"pass_fds\",\"namespace_argv\",\"exec_setup\",\"managed_wait\",\"background_status\",\"proxy_port\",\"inbound_port\","
                                "\"unconfined\",\"signal_scope\",\"landlock_profile\",\"abstract_unix_scope\"]}";
  if (visjail_landlock_abi() >= 3)
    return visjail_signal_scoped() ? rootless_scoped : rootless;
  return visjail_signal_scoped() ? scoped : fields;
#else
#error Unsupported vis-jail platform
#endif
}
