#ifndef VLINT_V053_SCOPE_H
#define VLINT_V053_SCOPE_H

#if defined(__linux__)
#include <stdbool.h>
#include <sys/stat.h>
static inline bool vlint_is_directory(const char *path) {
	struct stat buf;
	return stat(path, &buf) == 0 && S_ISDIR(buf.st_mode);
}
#endif

#if defined(__TINYC__) && !defined(_WIN32)
#include <pthread.h>
static pthread_once_t vlint_flat_once = PTHREAD_ONCE_INIT;
static pthread_key_t vlint_flat_key;
static void vlint_flat_init(void) { pthread_key_create(&vlint_flat_key, NULL); }
static void *vlint_flat_scope_get(void) {
	pthread_once(&vlint_flat_once, vlint_flat_init);
	return pthread_getspecific(vlint_flat_key);
}
static void vlint_flat_scope_set(void *scope) { pthread_setspecific(vlint_flat_key, scope); }
#else
static _Thread_local void *vlint_flat_scope;
static void *vlint_flat_scope_get(void) { return vlint_flat_scope; }
static void vlint_flat_scope_set(void *scope) { vlint_flat_scope = scope; }
#endif

#endif
