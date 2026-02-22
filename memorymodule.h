#ifndef MEMORYMODULE_H
#define MEMORYMODULE_H

#include <stddef.h>

typedef void *HMEMORYMODULE;

HMEMORYMODULE MemoryLoadLibrary(const void *data, size_t size);
void MemoryFreeLibrary(HMEMORYMODULE module);

#endif
