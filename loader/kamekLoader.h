#include <kamek.h>
#include <kamek_sdk.h>

struct DVDHandle;
struct MEMiHeapHead;
struct MEMAllocator;
struct CNTHandleNAND;
struct CNTFileInfoNAND;

struct loaderFunctions;

typedef void (*OSReport_t) (const char *str, ...);
typedef void (*OSFatal_t) (u32 *fg, u32 *bg, const char *str, ...);
typedef int (*ESP_OpenContentFile_t) (int fd);
typedef int (*ESP_SeekContentFile_t) (int fd, int offset, int origin);
typedef int (*ESP_ReadContentFile_t) (int fd, void* dst, u32 len);
typedef int (*ESP_CloseContentFile_t) (int fd);
typedef MEMiHeapHead* (*MEMCreateFrmHeapEx_t) (void* start, u32 size, u16 opt);
typedef void (*MEMInitAllocatorForFrmHeap_t) (MEMAllocator* allocator, struct MEMiHeapHead* heap, int align);
typedef int (*contentInitHandleNAND_t) (int contentNum, CNTHandleNAND* handle, MEMAllocator* memAlloc);
typedef int (*contentConvertPathToEntrynumNAND_t) (CNTHandleNAND* info, const char* path);
typedef int (*contentOpenNAND_t) (CNTHandleNAND* handle, const char* path, CNTFileInfoNAND* info);
typedef int (*contentReadNAND_t) (CNTFileInfoNAND* info, void* dst, u32 len, int offset);
typedef int (*contentCloseNAND_t) (CNTFileInfoNAND* info);
typedef int (*contentReleaseHandleNAND_t) (CNTHandleNAND* handle);
typedef MEMiHeapHead* (*MEMDestroyFrmHeap_t) (MEMiHeapHead* heap);
typedef int (*DVDConvertPathToEntrynum_t) (const char *path);
typedef bool (*DVDFastOpen_t) (int entrynum, DVDHandle *handle);
typedef int (*DVDReadPrio_t) (DVDHandle *handle, void *buffer, int length, int offset, int unk);
typedef bool (*DVDClose_t) (DVDHandle *handle);
typedef int (*sprintf_t) (char *str, const char *format, ...);
typedef void *(*KamekAlloc_t) (u32 size, bool isForCode, const loaderFunctions *funcs);
typedef void (*KamekFree_t) (void *buffer, bool isForCode, const loaderFunctions *funcs);


struct loaderFunctions {
    OSReport_t OSReport;
    OSFatal_t OSFatal;
#ifdef WAD_CONTENT
    ESP_OpenContentFile_t ESP_OpenContentFile;
    ESP_SeekContentFile_t ESP_SeekContentFile;
    ESP_ReadContentFile_t ESP_ReadContentFile;
    ESP_CloseContentFile_t ESP_CloseContentFile;
#elif defined(WAD_ARCHIVE)
    MEMCreateFrmHeapEx_t MEMCreateFrmHeapEx;
    MEMInitAllocatorForFrmHeap_t MEMInitAllocatorForFrmHeap;
    contentInitHandleNAND_t contentInitHandleNAND;
    contentConvertPathToEntrynumNAND_t contentConvertPathToEntrynumNAND;
    contentOpenNAND_t contentOpenNAND;
    contentReadNAND_t contentReadNAND;
    contentCloseNAND_t contentCloseNAND;
    contentReleaseHandleNAND_t contentReleaseHandleNAND;
    MEMDestroyFrmHeap_t MEMDestroyFrmHeap;
#else
    DVDConvertPathToEntrynum_t DVDConvertPathToEntrynum;
    DVDFastOpen_t DVDFastOpen;
    DVDReadPrio_t DVDReadPrio;
    DVDClose_t DVDClose;
#endif
    sprintf_t sprintf;
    KamekAlloc_t kamekAlloc;
    KamekFree_t kamekFree;
};


void kamekError(const loaderFunctions *funcs, const char *str);

#ifdef WAD_CONTENT
void loadKamekBinaryFromNAND(const loaderFunctions *funcs, int contentNum);
#elif defined(WAD_ARCHIVE)
void loadKamekBinaryFromNAND(const loaderFunctions *funcs, int contentNum, const char *path);
#else
void loadKamekBinaryFromDisc(const loaderFunctions *funcs, const char *path);
#endif
