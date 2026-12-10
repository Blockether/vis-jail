#ifndef VISJAIL_LANDLOCK_JAIL_H
#define VISJAIL_LANDLOCK_JAIL_H

int visjail_landlock_abi(void);
int visjail_landlock_enter(const char *profile, int abi);

#endif
