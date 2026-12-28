/* livemem.h - live state commands of c0f-ntfs (memscan, handles, kernel). Does not return. */
#ifndef C0F_LIVEMEM_H
#define C0F_LIVEMEM_H
int livemem_cmd(const char *cmd, const char *dir) __attribute__((noreturn));
#endif
