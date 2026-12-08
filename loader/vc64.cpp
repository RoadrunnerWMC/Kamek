#include "kamekLoader.h"

// by RoadrunnerWMC

#define CONTENT_NUM 2

#define STRINGIFY_(x) #x
#define STRINGIFY(x) STRINGIFY_(x)

typedef struct IPCIOVector {
    /* 0x0 */ void* base;
    /* 0x4 */ u32 length;
} IPCIOVector;

typedef void (*flush_cache_t) (void *buffer, size_t size);
typedef bool (*xlHeapTake_t) (void** ppHeap, s32 nByteCount);
typedef bool (*xlHeapFree_t) (void** ppHeap);
typedef int (*IOS_Ioctlv_t) (int fd, int type, int inCount, int outCount, IPCIOVector* vectors);

struct loaderFunctionsEx {
    loaderFunctions base;
    flush_cache_t __flush_cache;
    xlHeapTake_t xlHeapTake;
    xlHeapFree_t xlHeapFree;
    int *__esFd;
    IOS_Ioctlv_t IOS_Ioctlv;
    u32 *OSFatal_patch_addr;
};

static const loaderFunctionsEx *sFuncs;

void *allocAdapter(u32 size, bool isForCode, const loaderFunctions *funcs) {
    const loaderFunctionsEx *funcsEx = (const loaderFunctionsEx *)funcs;
    void *buffer;
    // "| 0x30000000" is a request for 0x20 alignment
    funcsEx->xlHeapTake(&buffer, size | 0x30000000);
    return buffer;
}
void freeAdapter(void *buffer, bool isForCode, const loaderFunctions *funcs) {
    const loaderFunctionsEx *funcsEx = (const loaderFunctionsEx *)funcs;
    funcsEx->xlHeapFree(&buffer);
}


int ESP_OpenContentFile(int fd) {
    u8 WORK[256] __attribute__((aligned(32)));

    IPCIOVector* vecWork = (IPCIOVector*)(WORK + 0xD8);
    s32* fdWork = (s32*)(WORK + 0x00);

    if (*sFuncs->__esFd < 0) {
        return -1017;
    }

    *fdWork = fd;
    vecWork->base = fdWork;
    vecWork->length = 4;
    return sFuncs->IOS_Ioctlv(*sFuncs->__esFd, 9, 1, 0, vecWork);
}

int ESP_CloseContentFile(int fd) {
    u8 WORK[256] __attribute__((aligned(32)));

    IPCIOVector* vecWork = (IPCIOVector*)(WORK + 0xD8);
    s32* fdWork = (s32*)(WORK + 0x00);

    if (*sFuncs->__esFd < 0 || fd < 0) {
        return -1017;
    }

    *fdWork = fd;
    vecWork->base = fdWork;
    vecWork->length = 4;
    return sFuncs->IOS_Ioctlv(*sFuncs->__esFd, 11, 1, 0, vecWork);
}


const loaderFunctionsEx functions = {
    {(OSReport_t) 0x8008C2A0,
    (OSFatal_t) 0x8008E120,
    (ESP_OpenContentFile_t) ESP_OpenContentFile,
    (ESP_SeekContentFile_t) 0x800FF5F8,
    (ESP_ReadContentFile_t) 0x800FF558,
    (ESP_CloseContentFile_t) ESP_CloseContentFile,
    (sprintf_t) 0x8015B1D0,
    allocAdapter,
    freeAdapter},
    (flush_cache_t) 0x80004304,
    (xlHeapTake_t) 0x80081104,
    (xlHeapFree_t) 0x80081378,
    (int*) 0x8025CE48,
    (IOS_Ioctlv_t) 0x800B9658,
    (u32*) 0x8008E2A8,
};


bool loadIntoVC64(bool ret) {
    sFuncs = &functions;

    // Before anything else, apply a bugfix to OSFatal() so that we can
    // display an error message if needed. It tries to set ___OSArenaHi
    // to the FST start address, which is initialized by the DVD system,
    // which WADs don't use -- so it ends up dereferencing a null
    // pointer and crashing. Later versions of the SDK (I checked New
    // Super Mario Bros. Wii) add a null check here, and use the value
    // at 80003110 as a fallback. Since the FST start addr is guaranteed
    // to always be null in our case here, we can just do a
    // one-instruction patch to always load from the other address, for
    // simplicity
    *sFuncs->OSFatal_patch_addr = 0x80633110;  // lwz r3, 0x3110(r3)  (originally "lwz r3, 0x38(r3)")
    sFuncs->__flush_cache(sFuncs->OSFatal_patch_addr, 4);

    sFuncs->base.OSReport("<< KAMEK - LOADER \trelease build: " __DATE__ " " __TIME__ " (" STRINGIFY(__CWCC__) "_" STRINGIFY(__CWBUILD__) ") >>\n");

    loadKamekBinaryFromNAND(&sFuncs->base, CONTENT_NUM);

    return ret;
}

kmBranch(0x80082550, loadIntoVC64);
