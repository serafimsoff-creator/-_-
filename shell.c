/* =====================================================================
 * efishell.c — простой UEFI-шелл с рабочим окружением (GNU-EFI)
 *
 * Команды:
 *   drives, ls, cd, mkdir, rmdir, del, edit, boot, wget, connect,
 *   login, rdisk, gui, help, clear, exit
 * ===================================================================== */

#include <efi.h>
#include <efilib.h>

/* ------------------------------------------------------------------
 * GUID (объявлены локально — не зависят от версии заголовков)
 * ------------------------------------------------------------------ */
static EFI_GUID FsGuid          = {0x964e5b22, 0x6459, 0x11d2, {0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static EFI_GUID BlkIoGuid       = {0x964e5b21, 0x6459, 0x11d2, {0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static EFI_GUID SnpGuid         = {0xA19832B9, 0xAC25, 0x11D3, {0x9A,0x2D,0x00,0x90,0x27,0x3F,0xC1,0x4D}};
static EFI_GUID PxeGuid         = {0x03c4e603, 0xac28, 0x11d3, {0x9a,0x2d,0x00,0x90,0x27,0x3f,0xc1,0x4d}};
static EFI_GUID FileInfoGuid    = {0x09576e92, 0x6d5f, 0x44de, {0xb2,0xba,0x6e,0x9a,0x0f,0x29,0xa8,0x8a}};
static EFI_GUID FsInfoGuid      = {0x09576e93, 0x6d5f, 0x44de, {0xb2,0xba,0x6e,0x9a,0x0f,0x29,0xa8,0x8a}};
static EFI_GUID LoadedImageGuid = {0x5b1b31a1, 0x9562, 0x11d2, {0x8e,0x3f,0x00,0xa0,0xc9,0x69,0x72,0x3b}};

#ifndef EFI_FILE_DIRECTORY
#define EFI_FILE_DIRECTORY 0x0000000000000010ULL
#endif
#ifndef EFI_FILE_READ_ONLY
#define EFI_FILE_READ_ONLY 0x0000000000000001ULL
#endif
#ifndef SCAN_UP
#define SCAN_UP    0x0001
#define SCAN_DOWN  0x0002
#define SCAN_RIGHT 0x0003
#define SCAN_LEFT  0x0004
#define SCAN_ESC   0x0017
#define SCAN_F1    0x0012
#define SCAN_F2    0x0013
#endif
#ifndef EFI_TEXT_ATTR
#define EFI_TEXT_ATTR(f, b) ((f) | ((b) << 4))
#endif

/* ------------------------------------------------------------------
 * Сетевые структуры (свои — независимы от заголовков прошивки).
 * Раскладка полей соответствует спецификации UEFI.
 * ------------------------------------------------------------------ */
typedef struct { UINT32 Addr[4]; } MY_IP;

typedef struct {
    UINT64 Started; UINT64 Ipv6Available; UINT64 Ipv6Supported;
    UINT64 UsingIpv6; UINT64 BisSupported; UINT64 BisDetected;
    UINT64 AutoArp; UINT64 SendGUID;
    UINT8 TTL; UINT8 ToS;
    UINT64 DhcpCompleted;
    UINT64 DhcpDiscoverValid;
    UINT64 DhcpAckReceived;
    UINT64 ProxyOfferReceived;
    UINT64 PxeDiscoverValid;
    UINT64 PxeReplyReceived;
    UINT64 PxeBisReplyReceived;
    UINT8 Reserved[9];
    MY_IP StationIp;
    MY_IP SubnetMask;
    UINT8 DhcpDiscover[1472];
    UINT8 DhcpAck[1472];
    UINT8 ProxyOffer[1472];
    UINT8 PxeDiscover[1472];
    UINT8 PxeReply[1472];
    UINT8 PxeBisReply[1472];
    MY_IP DhcpServer;
    MY_IP BootServerIp;
    CHAR8 BootFileName[128];
    UINT8 *DhcpDiscoverPtr;
    UINT8 *DhcpAckPtr;
    UINT8 *ProxyOfferPtr;
    UINT8 *PxeDiscoverPtr;
    UINT8 *PxeReplyPtr;
    UINT8 *PxeBisReplyPtr;
    UINT8 StationAddress[32];
} MY_PXE_MODE;

typedef struct {
    EFI_STATUS (EFIAPI *Start)  (VOID *This, BOOLEAN UseIpv6);
    EFI_STATUS (EFIAPI *Stop)   (VOID *This);
    EFI_STATUS (EFIAPI *Dhcp)   (VOID *This, BOOLEAN SortOffers);
    VOID *Discover;
    EFI_STATUS (EFIAPI *Mtftp)  (VOID *This, UINT16 Operation,
                                 VOID *BufferPtr, BOOLEAN Overwrite,
                                 UINT64 *BufferSize, UINTN *BlockSize,
                                 MY_IP *ServerIp, UINT8 *Filename,
                                 VOID *Info, BOOLEAN DontUseBuffer);
    VOID *UdpWrite;
    VOID *UdpRead;
    VOID *SetIpFilter;
    VOID *Arp;
    VOID *Ip;
    VOID *Udp;
    VOID *Callback;
    VOID *Mode;
} MY_PXE;

typedef struct {
    EFI_STATUS (EFIAPI *Start)          (VOID *This);
    EFI_STATUS (EFIAPI *Stop)           (VOID *This);
    EFI_STATUS (EFIAPI *Initialize)     (VOID *This, UINTN ExtraRx, UINTN ExtraTx);
    EFI_STATUS (EFIAPI *Reset)          (VOID *This, BOOLEAN ExtendedVerification);
    EFI_STATUS (EFIAPI *Shutdown)       (VOID *This);
    EFI_STATUS (EFIAPI *ReceiveFilters) (VOID *This, UINT32 Enable, UINT32 Disable,
                                         BOOLEAN ResetMCast, UINTN MCastFilterCnt, VOID *MCastFilter);
    EFI_STATUS (EFIAPI *StationAddress) (VOID *This, BOOLEAN Reset, VOID *New);
    EFI_STATUS (EFIAPI *Statistics)     (VOID *This, BOOLEAN Reset, UINTN *StatisticsSize, VOID *StatisticsTable);
    EFI_STATUS (EFIAPI *MCastIpToMac)   (VOID *This, BOOLEAN IPv6, VOID *IP, VOID *MAC);
    EFI_STATUS (EFIAPI *NvData)         (VOID *This, BOOLEAN ReadWrite, UINTN Offset, UINTN BufferSize, VOID *Buffer);
    EFI_STATUS (EFIAPI *GetStatus)      (VOID *This, UINT32 *InterruptStatus, VOID **TxBuf);
    EFI_STATUS (EFIAPI *Transmit)       (VOID *This, UINTN HeaderSize, UINTN BufferSize, VOID *Buffer,
                                         VOID *SrcAddr, VOID *DestAddr, UINT16 *Protocol);
    EFI_STATUS (EFIAPI *Receive)        (VOID *This, UINTN *HeaderSize, UINTN *BufferSize, VOID *Buffer,
                                         VOID *SrcAddr, VOID *DestAddr, UINT16 *Protocol);
    EFI_EVENT WaitForPacket;
    VOID *Mode;
} MY_SNP;

typedef struct {
    UINT64 State;
    UINT32 HwAddressSize;
    UINT32 MediaHeaderSize;
    UINT32 SupportedPacketFilters;
    UINT32 ReceiveFilterMask;
    UINT32 ReceiveFilterSetting;
    UINT8 IfType;
    BOOLEAN Promiscuous;
    UINT8 CurrentAddress[32];
    UINT8 BroadcastAddress[32];
    UINT8 PermanentAddress[32];
    UINT32 MCastFilterCount;
    UINT8 MCastFilter[16][32];
    UINT8 MCastIp[16][4];
    BOOLEAN MediaPresentSupported;
    BOOLEAN MediaPresent;
} MY_SNP_MODE;

/* ------------------------------------------------------------------
 * Вспомогательные строковые функции
 * ------------------------------------------------------------------ */
static UINTN slen(CHAR16 *s) { UINTN n = 0; while (s[n]) n++; return n; }
static VOID scpy(CHAR16 *d, CHAR16 *s) { while ((*d++ = *s++)) {} }
static VOID scat(CHAR16 *d, CHAR16 *s) { d += slen(d); scpy(d, s); }
static INTN scmp(CHAR16 *a, CHAR16 *b) { while (*a && (*a == *b)) { a++; b++; } return (INTN)*a - (INTN)*b; }
static VOID s2a(CHAR16 *s, CHAR8 *out, UINTN max) {
    UINTN i;
    for (i = 0; s[i] && i < max - 1; i++) out[i] = (CHAR8)(s[i] & 0xFF);
    out[i] = 0;
}
static UINTN a2u(CHAR16 *s) {
    UINTN v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return v;
}
static BOOLEAN ParseIp(CHAR16 *s, MY_IP *ip) {
    UINTN i;
    for (i = 0; i < 4; i++) {
        UINTN v = 0;
        if (!(*s >= '0' && *s <= '9')) return FALSE;
        while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
        if (v > 255) return FALSE;
        ip->Addr[i] = v;
        if (i < 3) { if (*s != '.') return FALSE; s++; }
    }
    return *s == 0;
}
static VOID PrintHexByte(UINT8 b) {
    static CHAR16 hex[] = L"0123456789abcdef";
    Print(L"%c%c", hex[(b >> 4) & 0xF], hex[b & 0xF]);
}
static VOID PrintIp(MY_IP *ip) {
    Print(L"%d.%d.%d.%d",
          (UINTN)ip->Addr[0], (UINTN)ip->Addr[1], (UINTN)ip->Addr[2], (UINTN)ip->Addr[3]);
}
static VOID pr_status(EFI_STATUS s) { Print(L"(0x%x)", (UINTN)s); }

/* ------------------------------------------------------------------
 * Глобальное состояние
 * ------------------------------------------------------------------ */
static EFI_SYSTEM_TABLE  *gST;
static EFI_BOOT_SERVICES *gBS;
static EFI_HANDLE         gImage;

#define MAXVOL 32
static EFI_HANDLE gVolH[MAXVOL];
static UINTN      gVolN = 0;
static UINTN      gCurV = 0;
static CHAR16     gCwd[512] = L"\\";
static EFI_FILE_PROTOCOL *gDir = NULL;

/* ==================================================================
 * Консольный ввод
 * ================================================================== */
static VOID readline(CHAR16 *buf, UINTN max) {
    UINTN n = 0, idx;
    EFI_INPUT_KEY k;
    while (1) {
        uefi_call_wrapper(gBS->WaitForEvent, 3, 1, &gST->ConIn->WaitForKey, &idx);
        if (uefi_call_wrapper(gST->ConIn->ReadKeyStroke, 2, gST->ConIn, &k) != EFI_SUCCESS) continue;
        if (k.UnicodeChar == 0x08 || k.UnicodeChar == 0x7F) {
            if (n > 0) { n--; Print(L"\b \b"); }
            continue;
        }
        if (k.UnicodeChar == L'\r' || k.UnicodeChar == L'\n') { Print(L"\r\n"); buf[n] = 0; return; }
        if (k.UnicodeChar >= 32 && n < max - 1) {
            buf[n++] = k.UnicodeChar;
            Print(L"%c", k.UnicodeChar);
        }
    }
}

/* ==================================================================
 * Тома и пути
 * ================================================================== */
static VOID InitVolumes(VOID) {
    EFI_HANDLE *list = NULL;
    UINTN n = 0, i;
    if (uefi_call_wrapper(gBS->LocateHandleBuffer, 5, ByProtocol, &FsGuid, NULL, &n, &list) != EFI_SUCCESS) return;
    for (i = 0; i < n && gVolN < MAXVOL; i++) gVolH[gVolN++] = list[i];
    if (list) uefi_call_wrapper(gBS->FreePool, 2, list);
}

static EFI_STATUS OpenRoot(UINTN v, EFI_FILE_PROTOCOL **root) {
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *sfs;
    if (v >= gVolN) return EFI_INVALID_PARAMETER;
    if (uefi_call_wrapper(gBS->HandleProtocol, 3, gVolH[v], &FsGuid, (VOID **)&sfs) != EFI_SUCCESS)
        return EFI_UNSUPPORTED;
    return uefi_call_wrapper(sfs->OpenVolume, 2, sfs, root);
}

/* разбор префикса fsN: */
static VOID SplitVol(CHAR16 *p, UINTN *v, CHAR16 *rest) {
    *v = gCurV;
    scpy(rest, L"\\");
    if (p[0] == 'f' && p[1] == 's') {
        UINTN n = 0, j = 2;
        while (p[j] >= '0' && p[j] <= '9') { n = n * 10 + (p[j++] - '0'); }
        if (p[j] == ':') { *v = n; p = p + j + 1; }
    }
    if (p[0] == 0) return;
    scpy(rest, p);
}

static EFI_STATUS OpenOn(UINTN v, CHAR16 *path, UINT64 mode, EFI_FILE_PROTOCOL **f) {
    EFI_FILE_PROTOCOL *root = NULL;
    EFI_STATUS s;
    s = OpenRoot(v, &root);
    if (EFI_ERROR(s)) return s;
    if (slen(path) == 0 || scmp(path, L"\\") == 0) { *f = root; return EFI_SUCCESS; }
    return uefi_call_wrapper(root->Open, 5, root, f, path, mode, 0);
}

static VOID ResolveArg(CHAR16 *arg, UINTN *v, CHAR16 *out) {
    CHAR16 rest[512];
    SplitVol(arg, v, rest);
    if (rest[0] == L'\\') { scpy(out, rest); return; }
    scpy(out, gCwd);
    if (slen(out) > 1) scat(out, L"\\");
    scat(out, rest);
}

static VOID NormalizePath(CHAR16 *path) {
    CHAR16 *parts[64];
    UINTN np = 0, kept = 0, i;
    CHAR16 tmp[512];
    CHAR16 *s;
    scpy(tmp, path);
    s = tmp;
    if (*s == L'\\') s++;
    while (*s && np < 64) {
        parts[np++] = s;
        while (*s && *s != L'\\') s++;
        if (*s) { *s = 0; s++; }
    }
    for (i = 0; i < np; i++) {
        if (scmp(parts[i], L".") == 0) continue;
        if (scmp(parts[i], L"..") == 0) { if (kept > 0) kept--; continue; }
        parts[kept++] = parts[i];
    }
    if (kept == 0) { scpy(path, L"\\"); return; }
    scpy(path, L"\\");
    for (i = 0; i < kept; i++) {
        scat(path, parts[i]);
        if (i < kept - 1) scat(path, L"\\");
    }
}

static UINTN MbFromBio(EFI_BLOCK_IO_PROTOCOL *bio) {
    return (UINTN)(((bio->Media->LastBlock + 1) * bio->Media->BlockSize) / (1024 * 1024));
}

/* ==================================================================
 * drives — все устройства
 * ================================================================== */
static VOID CmdDrives(VOID) {
    EFI_HANDLE *list;
    UINTN n, i, j;
    EFI_STATUS s;

    Print(L"Тома (файловые системы):\r\n");
    for (i = 0; i < gVolN; i++) {
        EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *sfs;
        EFI_FILE_PROTOCOL *root;
        UINT8 ibuf[512];
        UINTN isz = sizeof(ibuf);
        if (uefi_call_wrapper(gBS->HandleProtocol, 3, gVolH[i], &FsGuid, (VOID **)&sfs) != EFI_SUCCESS) continue;
        if (EFI_ERROR(uefi_call_wrapper(sfs->OpenVolume, 2, sfs, &root))) continue;
        if (uefi_call_wrapper(root->GetInfo, 4, root, &FsInfoGuid, &isz, ibuf) == EFI_SUCCESS) {
            EFI_FILE_SYSTEM_INFO *fsi = (EFI_FILE_SYSTEM_INFO *)ibuf;
            Print(L"  fs%d: метка=%s %s\r\n", i, fsi->VolumeLabel, fsi->ReadOnly ? L"[только чтение]" : L"[чтение+запись]");
        } else {
            Print(L"  fs%d:\r\n", i);
        }
        uefi_call_wrapper(root->Close, 1, root);
    }

    Print(L"Диски (BlockIO):\r\n");
    s = uefi_call_wrapper(gBS->LocateHandleBuffer, 5, ByProtocol, &BlkIoGuid, NULL, &n, &list);
    if (!EFI_ERROR(s)) {
        for (i = 0; i < n; i++) {
            EFI_BLOCK_IO_PROTOCOL *bio;
            if (uefi_call_wrapper(gBS->HandleProtocol, 3, list[i], &BlkIoGuid, (VOID **)&bio) != EFI_SUCCESS) continue;
            if (!bio->Media) continue;
            Print(L"  blk%d: %d МиБ, блок %d байт%s%s\r\n", i, MbFromBio(bio),
                  (UINTN)bio->Media->BlockSize,
                  bio->Media->RemovableMedia ? L" [съёмный: USB/SD]" : L"",
                  bio->Media->LogicalPartition ? L" [раздел]" : L" [устройство]");
        }
        uefi_call_wrapper(gBS->FreePool, 2, list);
    }

    Print(L"Сетевые адаптеры:\r\n");
    s = uefi_call_wrapper(gBS->LocateHandleBuffer, 5, ByProtocol, &SnpGuid, NULL, &n, &list);
    if (!EFI_ERROR(s)) {
        for (i = 0; i < n; i++) {
            MY_SNP *snp;
            MY_SNP_MODE *m;
            if (uefi_call_wrapper(gBS->HandleProtocol, 3, list[i], &SnpGuid, (VOID **)&snp) != EFI_SUCCESS) continue;
            m = (MY_SNP_MODE *)snp->Mode;
            Print(L"  net%d: MAC=", i);
            for (j = 0; j < m->HwAddressSize && j < 8; j++) PrintHexByte(m->CurrentAddress[j]);
            Print(L"  тип=%d (%s)\r\n", (UINTN)m->IfType,
                  m->IfType == 71 ? L"Wi-Fi 802.11" : L"проводной/прочий");
        }
        uefi_call_wrapper(gBS->FreePool, 2, list);
    }
}

/* ==================================================================
 * ls / cd / mkdir / rmdir / del
 * ================================================================== */
static VOID PrintDirEntries(EFI_FILE_PROTOCOL *d) {
    UINT8 buf[1024];
    uefi_call_wrapper(d->SetPosition, 2, d, 0);
    while (1) {
        UINTN sz = sizeof(buf);
        if (EFI_ERROR(uefi_call_wrapper(d->Read, 3, d, &sz, buf)) || sz == 0) break;
        EFI_FILE_INFO *fi = (EFI_FILE_INFO *)buf;
        if (scmp(fi->FileName, L".") == 0 || scmp(fi->FileName, L"..") == 0) continue;
        if (fi->Attribute & EFI_FILE_DIRECTORY)
            Print(L"  <DIR>      %s\r\n", fi->FileName);
        else
            Print(L"  %u байт  %s\r\n", (UINTN)fi->FileSize, fi->FileName);
    }
}

static VOID CmdLs(CHAR16 *arg) {
    EFI_FILE_PROTOCOL *d;
    UINTN v;
    CHAR16 full[512];
    UINT8 ibuf[512];
    UINTN isz;

    if (slen(arg) == 0) { PrintDirEntries(gDir); return; }
    ResolveArg(arg, &v, full);
    if (EFI_ERROR(OpenOn(v, full, EFI_FILE_MODE_READ, &d))) {
        Print(L"ls: путь не найден\r\n");
        return;
    }
    isz = sizeof(ibuf);
    if (uefi_call_wrapper(d->GetInfo, 4, d, &FileInfoGuid, &isz, ibuf) == EFI_SUCCESS) {
        EFI_FILE_INFO *fi = (EFI_FILE_INFO *)ibuf;
        if (!(fi->Attribute & EFI_FILE_DIRECTORY)) {
            Print(L"  файл: %s, %u байт\r\n", fi->FileName, (UINTN)fi->FileSize);
            uefi_call_wrapper(d->Close, 1, d);
            return;
        }
    }
    PrintDirEntries(d);
    uefi_call_wrapper(d->Close, 1, d);
}

static VOID CmdCd(CHAR16 *arg) {
    UINTN v;
    CHAR16 rest[512], full[512];
    EFI_FILE_PROTOCOL *d;
    UINT8 ibuf[512];
    UINTN isz;

    if (slen(arg) == 0) { Print(L"%s\r\n", gCwd); return; }
    SplitVol(arg, &v, rest);
    if (rest[0] == 0) scpy(full, L"\\");
    else if (rest[0] == L'\\') scpy(full, rest);
    else {
        scpy(full, gCwd);
        if (slen(full) > 1) scat(full, L"\\");
        scat(full, rest);
        NormalizePath(full);
    }
    if (EFI_ERROR(OpenOn(v, full, EFI_FILE_MODE_READ, &d))) {
        Print(L"cd: путь не найден\r\n");
        return;
    }
    isz = sizeof(ibuf);
    if (EFI_ERROR(uefi_call_wrapper(d->GetInfo, 4, d, &FileInfoGuid, &isz, ibuf)) ||
        !(((EFI_FILE_INFO *)ibuf)->Attribute & EFI_FILE_DIRECTORY)) {
        uefi_call_wrapper(d->Close, 1, d);
        Print(L"cd: это не каталог\r\n");
        return;
    }
    if (gDir) uefi_call_wrapper(gDir->Close, 1, gDir);
    gDir = d;
    gCurV = v;
    scpy(gCwd, full);
}

static VOID CmdMkdir(CHAR16 *arg) {
    EFI_FILE_PROTOCOL *d = NULL, *nd = NULL;
    UINTN v, i;
    CHAR16 dirpart[512], name[256], dirfull[512];
    EFI_STATUS s;

    if (slen(arg) == 0) { Print(L"mkdir <имя>\r\n"); return; }
    for (i = slen(arg); i > 0; i--) if (arg[i-1] == L'\\') break;
    if (i > 0) {
        scpy(name, arg + i);
        arg[i-1] = 0;
        scpy(dirpart, arg);
        ResolveArg(dirpart, &v, dirfull);
        s = OpenOn(v, dirfull, EFI_FILE_MODE_READ, &d);
        if (EFI_ERROR(s)) { Print(L"mkdir: каталог не найден "); pr_status(s); Print(L"\r\n"); return; }
        s = uefi_call_wrapper(d->Open, 5, d, &nd, name,
                              EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_CREATE, 0);
        uefi_call_wrapper(d->Close, 1, d);
    } else {
        s = uefi_call_wrapper(gDir->Open, 5, gDir, &nd, arg,
                              EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_CREATE, 0);
    }
    if (EFI_ERROR(s)) { Print(L"mkdir: ошибка "); pr_status(s); Print(L"\r\n"); return; }
    uefi_call_wrapper(nd->Close, 1, nd);
    Print(L"каталог создан\r\n");
}

static VOID DeleteEntry(CHAR16 *arg, CHAR16 *what) {
    EFI_FILE_PROTOCOL *d;
    UINTN v;
    CHAR16 full[512];
    UINT8 ibuf[512];
    UINTN isz;
    EFI_STATUS s;

    if (slen(arg) == 0) { Print(L"%s <имя>\r\n", what); return; }
    ResolveArg(arg, &v, full);
    if (EFI_ERROR(OpenOn(v, full, EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, &d))) {
        Print(L"%s: не найдено\r\n", what);
        return;
    }
    isz = sizeof(ibuf);
    s = uefi_call_wrapper(d->GetInfo, 4, d, &FileInfoGuid, &isz, ibuf);
    if (!EFI_ERROR(s) && (((EFI_FILE_INFO *)ibuf)->Attribute & EFI_FILE_DIRECTORY) && scmp(what, L"del") == 0) {
        uefi_call_wrapper(d->Close, 1, d);
        Print(L"del: это каталог, используйте rmdir\r\n");
        return;
    }
    s = uefi_call_wrapper(d->Delete, 1, d);
    if (s == EFI_SUCCESS) Print(L"удалено\r\n");
    else if (s == EFI_WARN_DELETE_FAILURE) { uefi_call_wrapper(d->Close, 1, d); Print(L"каталог не пуст\r\n"); }
    else { uefi_call_wrapper(d->Close, 1, d); Print(L"%s: ошибка ", what); pr_status(s); Print(L"\r\n"); }
}

/* ==================================================================
 * edit — построчный редактор
 * ================================================================== */
#define MAXLINES 256
static CHAR8 *gLines[MAXLINES];
static UINTN gLnN = 0;

static VOID FreeLines(VOID) {
    UINTN i;
    for (i = 0; i < gLnN; i++) if (gLines[i]) uefi_call_wrapper(gBS->FreePool, 2, gLines[i]);
    gLnN = 0;
}

static VOID EditList(VOID) {
    UINTN i;
    if (gLnN == 0) { Print(L"(пусто)\r\n"); return; }
    for (i = 0; i < gLnN; i++) Print(L"%d| %s\r\n", i + 1, (CHAR16 *)gLines[i]);
}

static EFI_STATUS EditSave(EFI_FILE_PROTOCOL *dir, CHAR16 *name) {
    EFI_FILE_PROTOCOL *f = NULL;
    EFI_STATUS s;
    UINTN total = 0, i, sz, p = 0;
    UINT8 *out = NULL;

    for (i = 0; i < gLnN; i++) total += slen((CHAR16 *)gLines[i]) + 1;
    if (EFI_ERROR(uefi_call_wrapper(gBS->AllocatePool, 3, EfiLoaderData, total + 1, (VOID **)&out)))
        return EFI_OUT_OF_RESOURCES;
    for (i = 0; i < gLnN; i++) {
        CHAR16 *l = (CHAR16 *)gLines[i];
        UINTN j;
        for (j = 0; l[j]; j++) out[p++] = (UINT8)l[j];
        out[p++] = '\n';
    }
    s = uefi_call_wrapper(dir->Open, 5, dir, &f, name,
                          EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_CREATE, 0);
    if (!EFI_ERROR(s)) {
        sz = p;
        s = uefi_call_wrapper(f->Write, 3, f, &sz, out);
        uefi_call_wrapper(f->Close, 1, f);
    }
    uefi_call_wrapper(gBS->FreePool, 2, out);
    return s;
}

static VOID CmdEdit(CHAR16 *arg) {
    CHAR16 name[256], cmd[512], full[512];
    UINTN v, i;
    EFI_FILE_PROTOCOL *dir = NULL, *f = NULL;
    EFI_STATUS s;

    if (slen(arg) == 0) { Print(L"edit <файл>\r\n"); return; }
    for (i = slen(arg); i > 0; i--) if (arg[i-1] == L'\\') break;
    scpy(name, arg + i);
    if (i > 0) {
        CHAR16 dirpart[512], dirfull[512];
        arg[i-1] = 0;
        scpy(dirpart, arg);
        ResolveArg(dirpart, &v, dirfull);
        if (EFI_ERROR(OpenOn(v, dirfull, EFI_FILE_MODE_READ, &dir))) {
            Print(L"edit: каталог не найден\r\n");
            return;
        }
        scpy(full, dirfull);
        if (slen(full) > 1) scat(full, L"\\");
        scat(full, name);
    } else {
        v = gCurV;
        dir = gDir;
        scpy(full, gCwd);
        if (slen(full) > 1) scat(full, L"\\");
        scat(full, name);
    }

    FreeLines();
    if (!EFI_ERROR(OpenOn(v, full, EFI_FILE_MODE_READ, &f))) {
        UINT8 ibuf[512];
        UINTN isz = sizeof(ibuf);
        if (uefi_call_wrapper(f->GetInfo, 4, f, &FileInfoGuid, &isz, ibuf) == EFI_SUCCESS) {
            EFI_FILE_INFO *fi = (EFI_FILE_INFO *)ibuf;
            UINTN size = (UINTN)fi->FileSize;
            if (size > 0) {
                UINT8 *data;
                UINTN rs = size;
                if (!EFI_ERROR(uefi_call_wrapper(gBS->AllocatePool, 3, EfiLoaderData, size + 1, (VOID **)&data))) {
                    if (!EFI_ERROR(uefi_call_wrapper(f->Read, 3, f, &rs, data))) {
                        UINTN p = 0, st = 0;
                        while (p < size && gLnN < MAXLINES) {
                            if (data[p] == '\r') { p++; continue; }
                            if (data[p] == '\n' || p == size - 1) {
                                UINTN len = p - st;
                                CHAR8 *line;
                                if (data[p] != '\n') len = p - st + 1;
                                uefi_call_wrapper(gBS->AllocatePool, 3, EfiLoaderData, (len + 1) * 2, (VOID **)&line);
                                for (i = 0; i < len; i++) ((CHAR16 *)line)[i] = (CHAR16)data[st + i];
                                ((CHAR16 *)line)[len] = 0;
                                gLines[gLnN++] = line;
                                st = p + 1;
                            }
                            p++;
                        }
                    }
                    uefi_call_wrapper(gBS->FreePool, 2, data);
                }
            }
        }
        uefi_call_wrapper(f->Close, 1, f);
    }

    Print(L"Редактор: %s (строк: %d)\r\n", arg, gLnN);
    Print(L"/l список | /w сохранить | /q выход | /d N удалить строку | /i N текст | текст — добавить строку\r\n");
    EditList();
    while (1) {
        Print(L"ed> ");
        readline(cmd, sizeof(cmd) / sizeof(CHAR16));
        if (scmp(cmd, L"/q") == 0) break;
        if (scmp(cmd, L"/w") == 0) {
            s = EditSave(dir, name);
            if (EFI_ERROR(s)) { Print(L"ошибка сохранения "); pr_status(s); Print(L"\r\n"); }
            else Print(L"сохранено\r\n");
            continue;
        }
        if (scmp(cmd, L"/l") == 0) { EditList(); continue; }
        if (cmd[0] == L'/' && cmd[1] == L'd' && (cmd[2] == L' ' || cmd[2] == 0)) {
            UINTN n;
            CHAR16 *p = cmd + 2;
            while (*p == L' ') p++;
            n = a2u(p);
            if (n < 1 || n > gLnN) { Print(L"нет строки %d\r\n", n); continue; }
            uefi_call_wrapper(gBS->FreePool, 2, gLines[n - 1]);
            for (i = n - 1; i < gLnN - 1; i++) gLines[i] = gLines[i + 1];
            gLnN--;
            continue;
        }
        if (cmd[0] == L'/' && cmd[1] == L'i') {
            UINTN n;
            CHAR16 *p = cmd + 2;
            while (*p == L' ') p++;
            n = a2u(p);
            while (*p && *p != L' ') p++;
            while (*p == L' ') p++;
            if (n < 1 || n > gLnN + 1) { Print(L"номер строки?\r\n"); continue; }
            if (gLnN >= MAXLINES) { Print(L"предел строк\r\n"); continue; }
            {
                CHAR8 *line;
                uefi_call_wrapper(gBS->AllocatePool, 3, EfiLoaderData, (slen(p) + 1) * 2, (VOID **)&line);
                scpy((CHAR16 *)line, p);
                for (i = gLnN; i > n - 1; i--) gLines[i] = gLines[i - 1];
                gLines[n - 1] = line;
                gLnN++;
            }
            continue;
        }
        if (slen(cmd) > 0 && gLnN < MAXLINES) {
            CHAR8 *line;
            uefi_call_wrapper(gBS->AllocatePool, 3, EfiLoaderData, (slen(cmd) + 1) * 2, (VOID **)&line);
            scpy((CHAR16 *)line, cmd);
            gLines[gLnN++] = line;
        }
    }
    FreeLines();
    if (dir && dir != gDir) uefi_call_wrapper(dir->Close, 1, dir);
}

/* ==================================================================
 * Сеть: connect / login / wget
 * ================================================================== */
static EFI_STATUS NetUpNic(EFI_HANDLE h) {
    MY_SNP *snp;
    MY_SNP_MODE *m;
    MY_PXE *pxe;
    EFI_STATUS s;
    UINTN j;

    if (uefi_call_wrapper(gBS->HandleProtocol, 3, h, &SnpGuid, (VOID **)&snp) != EFI_SUCCESS) return EFI_NOT_FOUND;
    m = (MY_SNP_MODE *)snp->Mode;

    Print(L"адаптер: MAC=");
    for (j = 0; j < m->HwAddressSize && j < 8; j++) PrintHexByte(m->CurrentAddress[j]);
    Print(L"  тип=%d (%s)\r\n", (UINTN)m->IfType, m->IfType == 71 ? L"Wi-Fi 802.11" : L"проводной");

    s = uefi_call_wrapper(snp->Start, 1, snp);
    if (EFI_ERROR(s) && s != EFI_ALREADY_STARTED) { Print(L"  Start "); pr_status(s); Print(L"\r\n"); return s; }
    s = uefi_call_wrapper(snp->Initialize, 3, snp, 0, 0);
    if (EFI_ERROR(s) && s != EFI_ACCESS_DENIED) { Print(L"  Initialize "); pr_status(s); Print(L"\r\n"); return s; }
    Print(L"  физическая линия: %s\r\n", m->MediaPresent ? L"подключена" : L"НЕ ПОДКЛЮЧЕНА");

    if (uefi_call_wrapper(gBS->HandleProtocol, 3, h, &PxeGuid, (VOID **)&pxe) != EFI_SUCCESS) {
        Print(L"  PXE Base Code недоступен (стек TCP/IP не даёт прошивка)\r\n");
        return EFI_UNSUPPORTED;
    }
    s = uefi_call_wrapper(pxe->Start, 2, pxe, FALSE);
    if (EFI_ERROR(s) && s != EFI_ALREADY_STARTED) { Print(L"  PXE Start "); pr_status(s); Print(L"\r\n"); return s; }
    if (!((MY_PXE_MODE *)pxe->Mode)->DhcpCompleted) {
        Print(L"  DHCP (может занять до минуты)...\r\n");
        s = uefi_call_wrapper(pxe->Dhcp, 2, pxe, FALSE);
        if (EFI_ERROR(s)) { Print(L"  DHCP не удался "); pr_status(s); Print(L"\r\n"); return s; }
    }
    Print(L"  IP: ");  PrintIp(&((MY_PXE_MODE *)pxe->Mode)->StationIp);
    Print(L"  маска: "); PrintIp(&((MY_PXE_MODE *)pxe->Mode)->SubnetMask);
    Print(L"\r\n");
    return EFI_SUCCESS;
}

static VOID CmdConnect(VOID) {
    EFI_HANDLE *list;
    UINTN n, i;
    if (EFI_ERROR(uefi_call_wrapper(gBS->LocateHandleBuffer, 5, ByProtocol, &SnpGuid, NULL, &n, &list)) || n == 0) {
        Print(L"сетевых адаптеров не найдено\r\n");
        return;
    }
    for (i = 0; i < n; i++) {
        if (!EFI_ERROR(NetUpNic(list[i]))) {
            Print(L"сеть подключена (DHCP ok)\r\n");
            uefi_call_wrapper(gBS->FreePool, 2, list);
            return;
        }
    }
    uefi_call_wrapper(gBS->FreePool, 2, list);
    Print(L"подключиться не удалось\r\n");
}

static VOID CmdLogin(VOID) {
    EFI_HANDLE *list;
    UINTN n, i;
    BOOLEAN any = FALSE, found_wifi = FALSE;

    if (EFI_ERROR(uefi_call_wrapper(gBS->LocateHandleBuffer, 5, ByProtocol, &SnpGuid, NULL, &n, &list)) || n == 0) {
        Print(L"адаптеров не найдено\r\n");
        return;
    }
    for (i = 0; i < n; i++) {
        MY_SNP *snp;
        MY_SNP_MODE *m;
        if (uefi_call_wrapper(gBS->HandleProtocol, 3, list[i], &SnpGuid, (VOID **)&snp) != EFI_SUCCESS) continue;
        m = (MY_SNP_MODE *)snp->Mode;
        any = TRUE;
        if (m->IfType == 71) {
            found_wifi = TRUE;
            Print(L"Wi-Fi адаптер найден (IfType=71). Ассоциация с точкой доступа в UEFI\r\n");
            Print(L"зависит от прошивки (EFI_WIFI_PROTOCOL реализуют немногие). Пробую DHCP...\r\n");
            if (!EFI_ERROR(NetUpNic(list[i]))) {
                Print(L"Wi-Fi подключен\r\n");
                uefi_call_wrapper(gBS->FreePool, 2, list);
                return;
            }
        }
    }
    uefi_call_wrapper(gBS->FreePool, 2, list);
    if (!any) Print(L"адаптеров не найдено\r\n");
    else if (!found_wifi) Print(L"Wi-Fi адаптеров не найдено (только проводные)\r\n");
}

static VOID CmdWget(CHAR16 *args) {
    CHAR16 spec[512], outname[256], ipstr[64], fname[256], fn[256];
    CHAR16 *p, *q;
    UINTN i;
    MY_IP ip;
    CHAR8 fn8[256];
    MY_PXE *pxe = NULL;
    EFI_HANDLE *list;
    UINTN n, j;
    EFI_STATUS s;
    UINT64 fsize = 0;
    UINT8 *buf = NULL;

    if (slen(args) == 0) { Print(L"wget tftp://IP/имя_файла [имя_выхода]\r\n"); return; }
    scpy(spec, args);
    q = spec;
    while (*q && *q != L' ') q++;
    if (*q) { *q = 0; q++; while (*q == L' ') q++; scpy(outname, q); }
    else scpy(outname, L"");

    if (slen(spec) < 7 || spec[0] != 't' || spec[1] != 'f' || spec[2] != 't' ||
        spec[3] != 'p' || spec[4] != ':' || spec[5] != '/' || spec[6] != '/') {
        Print(L"wget: поддерживается только tftp://IP/файл\r\n");
        Print(L"(HTTP требует сетевого стека прошивки — см. README)\r\n");
        return;
    }
    p = spec + 7;
    for (i = 0; p[i] && p[i] != L'/'; i++) ipstr[i] = p[i];
    ipstr[i] = 0;
    if (p[i] != L'/' || p[i + 1] == 0) { Print(L"wget: нужен путь: tftp://IP/файл\r\n"); return; }
    p += i + 1;
    scpy(fname, p);
    if (!ParseIp(ipstr, &ip)) { Print(L"wget: не разобрал IP '%s'\r\n", ipstr); return; }
    if (slen(outname) == 0) scpy(fn, fname);
    else scpy(fn, outname);
    s2a(fname, fn8, sizeof(fn8));

    if (EFI_ERROR(uefi_call_wrapper(gBS->LocateHandleBuffer, 5, ByProtocol, &SnpGuid, NULL, &n, &list)) || n == 0) {
        Print(L"wget: нет сетевых адаптеров\r\n");
        return;
    }
    for (j = 0; j < n; j++) {
        if (uefi_call_wrapper(gBS->HandleProtocol, 3, list[j], &PxeGuid, (VOID **)&pxe) == EFI_SUCCESS) break;
        pxe = NULL;
    }
    uefi_call_wrapper(gBS->FreePool, 2, list);
    if (!pxe) { Print(L"wget: PXE Base Code не найден (сначала connect)\r\n"); return; }

    s = uefi_call_wrapper(pxe->Start, 2, pxe, FALSE);
    if (EFI_ERROR(s) && s != EFI_ALREADY_STARTED) { Print(L"wget: PXE Start "); pr_status(s); Print(L"\r\n"); return; }
    if (!((MY_PXE_MODE *)pxe->Mode)->DhcpCompleted) {
        Print(L"DHCP...\r\n");
        s = uefi_call_wrapper(pxe->Dhcp, 2, pxe, FALSE);
        if (EFI_ERROR(s)) { Print(L"wget: DHCP не удался "); pr_status(s); Print(L"\r\n"); return; }
    }

    Print(L"TFTP GET_FILE_SIZE...\r\n");
    s = uefi_call_wrapper(pxe->Mtftp, 10, pxe, 1 /*TFTP_GET_FILE_SIZE*/, NULL, FALSE, &fsize,
                          NULL, &ip, (UINT8 *)fn8, NULL, FALSE);
    if (EFI_ERROR(s) || fsize == 0) { Print(L"wget: файл не найден "); pr_status(s); Print(L"\r\n"); return; }
    Print(L"размер: %u байт\r\n", (UINTN)fsize);

    if (EFI_ERROR(uefi_call_wrapper(gBS->AllocatePool, 3, EfiLoaderData, (UINTN)fsize, (VOID **)&buf))) {
        Print(L"wget: нет памяти\r\n");
        return;
    }
    s = uefi_call_wrapper(pxe->Mtftp, 10, pxe, 2 /*TFTP_READ_FILE*/, buf, FALSE, &fsize,
                          NULL, &ip, (UINT8 *)fn8, NULL, FALSE);
    if (EFI_ERROR(s)) {
        uefi_call_wrapper(gBS->FreePool, 2, buf);
        Print(L"wget: ошибка передачи "); pr_status(s); Print(L"\r\n");
        return;
    }

    {
        EFI_FILE_PROTOCOL *f = NULL;
        UINTN wsz = (UINTN)fsize;
        s = uefi_call_wrapper(gDir->Open, 5, gDir, &f, fn,
                              EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_CREATE, 0);
        if (EFI_ERROR(s) || !f) {
            uefi_call_wrapper(gBS->FreePool, 2, buf);
            Print(L"wget: не создать файл "); pr_status(s); Print(L"\r\n");
            return;
        }
        s = uefi_call_wrapper(f->Write, 3, f, &wsz, buf);
        uefi_call_wrapper(f->Close, 1, f);
        uefi_call_wrapper(gBS->FreePool, 2, buf);
        if (EFI_ERROR(s)) { Print(L"wget: запись не удалась "); pr_status(s); Print(L"\r\n"); return; }
        Print(L"скачано: %s (%u байт)\r\n", fn, (UINTN)fsize);
    }
}

/* ==================================================================
 * boot — загрузка .efi / образов
 * ================================================================== */
static BOOLEAN IsSuffix(CHAR16 *arg, CHAR16 *sfx) {
    UINTN la = slen(arg), ls = slen(sfx), i;
    if (la < ls) return FALSE;
    for (i = 0; i < ls; i++) {
        CHAR16 a = arg[la - ls + i], b = sfx[i];
        if (a >= L'A' && a <= L'Z') a += 32;
        if (a != b) return FALSE;
    }
    return TRUE;
}

static VOID CmdBoot(CHAR16 *arg) {
    UINTN v;
    CHAR16 rest[512], full[512], target[512];
    EFI_STATUS s;
    EFI_FILE_PROTOCOL *f = NULL;
    EFI_DEVICE_PATH *dp;
    EFI_HANDLE child = NULL;
    UINTN exitData = 0;
    CHAR16 *exitStr = NULL;
    BOOLEAN isImg = FALSE;

    if (IsSuffix(arg, L".img") || IsSuffix(arg, L".iso")) isImg = TRUE;

    if (slen(arg) == 0) {
        Print(L"boot <fsN:\\путь\\файл.efi> | boot fsN (грузит fsN:\\EFI\\BOOT\\BOOTX64.EFI)\r\n");
        return;
    }

    if (isImg) {
        Print(L"образ %s смонтировать нельзя. Запишите его на носитель:\r\n", arg);
        Print(L"  Linux:   dd if=образ.img of=/dev/sdX bs=4M status=progress\r\n");
        Print(L"  Windows: Rufus / balenaEtcher\r\n");
        Print(L"затем загрузите: boot fsN\r\n");
        return;
    }

    /* аргумент вида fsN (без двоеточия) */
    if (arg[0] == 'f' && arg[1] == 's') {
        UINTN n = 0, j = 2;
        while (arg[j] >= '0' && arg[j] <= '9') { n = n * 10 + (arg[j++] - '0'); }
        if (arg[j] == 0) { v = n; scpy(rest, L"\\"); goto have_vol; }
    }
    SplitVol(arg, &v, rest);
have_vol:
    if (!IsSuffix(arg, L".efi") && !IsSuffix(arg, L".EFI")) {
        if (slen(rest) <= 1) scpy(target, L"\\EFI\\BOOT\\BOOTX64.EFI");
        else if (rest[0] == L'\\') {
            scpy(target, rest);
            if (target[slen(target)-1] != L'\\') scat(target, L"\\");
            scat(target, L"EFI\\BOOT\\BOOTX64.EFI");
        } else {
            scpy(target, gCwd);
            if (slen(target) > 1) scat(target, L"\\");
            scat(target, rest);
            NormalizePath(target);
            scat(target, L"\\EFI\\BOOT\\BOOTX64.EFI");
        }
        if (EFI_ERROR(OpenOn(v, target, EFI_FILE_MODE_READ, &f))) {
            Print(L"загрузчик %s не найден (для ARM64 — BOOTAA64.EFI)\r\n", target);
            return;
        }
        uefi_call_wrapper(f->Close, 1, f);
    } else {
        ResolveArg(arg, &v, full);
        if (EFI_ERROR(OpenOn(v, full, EFI_FILE_MODE_READ, &f))) {
            Print(L"файл не найден "); pr_status(s); Print(L"\r\n");
            return;
        }
        uefi_call_wrapper(f->Close, 1, f);
        scpy(target, full);
    }

    dp = FileDevicePath(gVolH[v], target);
    s = uefi_call_wrapper(gBS->LoadImage, 6, FALSE, gImage, dp, NULL, 0, &child);
    if (EFI_ERROR(s)) { Print(L"LoadImage "); pr_status(s); Print(L"\r\n"); return; }
    s = uefi_call_wrapper(gBS->StartImage, 3, child, &exitData, &exitStr);
    Print(L"\r\nобраз завершился со статусом 0x%x\r\n", (UINTN)s);
    if (EFI_ERROR(s)) uefi_call_wrapper(gBS->UnloadImage, 2, child);
}

/* ==================================================================
 * rdisk — редактор разделов (MBR)
 * ================================================================== */
static EFI_BLOCK_IO_PROTOCOL *RdiskGet(UINTN idx) {
    EFI_HANDLE *list;
    UINTN n, i;
    VOID *p = NULL;
    if (EFI_ERROR(uefi_call_wrapper(gBS->LocateHandleBuffer, 5, ByProtocol, &BlkIoGuid, NULL, &n, &list)))
        return NULL;
    for (i = 0; i < n; i++) {
        if (i == idx) {
            uefi_call_wrapper(gBS->HandleProtocol, 3, list[i], &BlkIoGuid, &p);
            uefi_call_wrapper(gBS->FreePool, 2, list);
            return (EFI_BLOCK_IO_PROTOCOL *)p;
        }
    }
    uefi_call_wrapper(gBS->FreePool, 2, list);
    return NULL;
}

static VOID RdiskPrintMbr(UINT8 *mbr) {
    UINTN i;
    for (i = 0; i < 4; i++) {
        UINT8 *e = mbr + 446 + 16 * i;
        UINT32 start = e[8] | (e[9] << 8) | (e[10] << 16) | ((UINT32)e[11] << 24);
        UINT32 size  = e[12] | (e[13] << 8) | (e[14] << 16) | ((UINT32)e[15] << 24);
        UINT8 t = e[4];
        if (t == 0) { Print(L"  P%d: пусто\r\n", i + 1); continue; }
        Print(L"  P%d: %s (тип 0x%02x)%s LBA %u..%u (%u МиБ)\r\n",
              i + 1,
              t == 0x0B ? L"FAT32" : t == 0x0C ? L"FAT32 LBA" : t == 0x07 ? L"NTFS/exFAT" :
              t == 0x83 ? L"Linux" : t == 0xEE ? L"GPT-защитный" :
              t == 0x06 ? L"FAT16" : t == 0x0E ? L"FAT16 LBA" : L"прочее",
              (UINTN)t,
              e[0] ? L" [загрузочный]" : L"",
              (UINTN)start, (UINTN)(start + size - 1), (UINTN)(size / 2048));
    }
}

static VOID CmdRdisk(CHAR16 *args) {
    CHAR16 sub[64], rest[256];
    CHAR16 *p = args;
    UINTN i;

    if (slen(p) == 0) {
        Print(L"rdisk list | rdisk info N | rdisk new N | rdisk del N P | rdisk add N P type start size\r\n");
        return;
    }
    for (i = 0; *p && *p != L' ' && i < 63; i++) sub[i] = *p++;
    sub[i] = 0;
    while (*p == L' ') p++;
    scpy(rest, p);

    if (scmp(sub, L"list") == 0) {
        EFI_HANDLE *list;
        UINTN n, k;
        if (EFI_ERROR(uefi_call_wrapper(gBS->LocateHandleBuffer, 5, ByProtocol, &BlkIoGuid, NULL, &n, &list))) {
            Print(L"нет дисков\r\n");
            return;
        }
        for (k = 0; k < n; k++) {
            EFI_BLOCK_IO_PROTOCOL *bio;
            if (uefi_call_wrapper(gBS->HandleProtocol, 3, list[k], &BlkIoGuid, (VOID **)&bio) != EFI_SUCCESS) continue;
            if (!bio->Media) continue;
            Print(L"  rdisk %d: %u МиБ, блок %u байт%s\r\n", k, MbFromBio(bio),
                  (UINTN)bio->Media->BlockSize, bio->Media->ReadOnly ? L" [только чтение]" : L"");
        }
        uefi_call_wrapper(gBS->FreePool, 2, list);
        return;
    }

    if (scmp(sub, L"info") == 0) {
        EFI_BLOCK_IO_PROTOCOL *bio = RdiskGet(a2u(rest));
        UINT8 *mbr;
        EFI_STATUS s;
        if (!bio || !bio->Media) { Print(L"нет такого диска\r\n"); return; }
        Print(L"блок=%u байт, секторов=%u, размер=%u МиБ\r\n",
              (UINTN)bio->Media->BlockSize, (UINTN)(bio->Media->LastBlock + 1), MbFromBio(bio));
        if (EFI_ERROR(uefi_call_wrapper(gBS->AllocatePool, 3, EfiLoaderData, 512, (VOID **)&mbr))) return;
        s = uefi_call_wrapper(bio->ReadBlocks, 5, bio, bio->Media->MediaId, 0, 512, mbr);
        if (EFI_ERROR(s)) { uefi_call_wrapper(gBS->FreePool, 2, mbr); Print(L"чтение "); pr_status(s); Print(L"\r\n"); return; }
        if (mbr[510] != 0x55 || mbr[511] != 0xAA) Print(L"сигнатура MBR отсутствует (не MBR-диск?)\r\n");
        else RdiskPrintMbr(mbr);
        uefi_call_wrapper(gBS->FreePool, 2, mbr);
        return;
    }

    if (scmp(sub, L"new") == 0 || scmp(sub, L"del") == 0 || scmp(sub, L"add") == 0) {
        EFI_BLOCK_IO_PROTOCOL *bio;
        UINT8 mbr[512];
        EFI_STATUS s;
        UINTN nums[5], nn = 0, idx, k;
        CHAR16 *tok = rest, conf[64];
        BOOLEAN ok = FALSE;

        while (*tok && nn < 5) {
            while (*tok == L' ') tok++;
            if (!*tok) break;
            nums[nn++] = a2u(tok);
            while (*tok && *tok != L' ') tok++;
        }
        if (nn < 1) { Print(L"нужен номер диска\r\n"); return; }
        idx = nums[0];
        bio = RdiskGet(idx);
        if (!bio || !bio->Media || bio->Media->ReadOnly) {
            Print(L"диск недоступен или только для чтения\r\n");
            return;
        }
        s = uefi_call_wrapper(bio->ReadBlocks, 5, bio, bio->Media->MediaId, 0, 512, mbr);
        if (EFI_ERROR(s)) { Print(L"чтение "); pr_status(s); Print(L"\r\n"); return; }

        if (scmp(sub, L"new") == 0) {
            Print(L"ВНИМАНИЕ: таблица разделов диска rdisk %d будет СТЁРТА!\r\n", idx);
            Print(L"введите YES: ");
            readline(conf, sizeof(conf) / sizeof(CHAR16));
            if (scmp(conf, L"YES") != 0) { Print(L"отменено\r\n"); return; }
            for (k = 0; k < 512; k++) mbr[k] = 0;
            mbr[510] = 0x55; mbr[511] = 0xAA;
            ok = TRUE;
        } else if (scmp(sub, L"del") == 0) {
            UINT8 *e;
            if (nn < 2 || nums[1] < 1 || nums[1] > 4) { Print(L"del <диск> <раздел 1..4>\r\n"); return; }
            e = mbr + 446 + 16 * (nums[1] - 1);
            Print(L"ВНИМАНИЕ: запись P%d диска rdisk %d будет удалена из таблицы\r\n", nums[1], idx);
            Print(L"(данные на разделе не тронуты). Введите YES: ");
            readline(conf, sizeof(conf) / sizeof(CHAR16));
            if (scmp(conf, L"YES") != 0) { Print(L"отменено\r\n"); return; }
            for (k = 0; k < 16; k++) e[k] = 0;
            ok = TRUE;
        } else {
            UINT8 *e;
            UINT32 start, size, type;
            if (nn < 5) { Print(L"add <диск> <P 1..4> <тип 0x0C> <start LBA> <size секторов>\r\n"); return; }
            type = (UINT32)nums[2];
            start = (UINT32)nums[3];
            size = (UINT32)nums[4];
            e = mbr + 446 + 16 * (nums[1] - 1);
            if (e[4] != 0) { Print(L"слот занят (сначала rdisk del)\r\n"); return; }
            Print(L"будет создана запись P%d: тип 0x%02x, LBA %u..%u. Введите YES: ",
                  nums[1], (UINTN)type, (UINTN)start, (UINTN)(start + size - 1));
            readline(conf, sizeof(conf) / sizeof(CHAR16));
            if (scmp(conf, L"YES") != 0) { Print(L"отменено\r\n"); return; }
            for (k = 0; k < 16; k++) e[k] = 0;
            e[4] = (UINT8)type;
            e[8]  = (UINT8)(start & 0xFF);        e[9]  = (UINT8)((start >> 8) & 0xFF);
            e[10] = (UINT8)((start >> 16) & 0xFF); e[11] = (UINT8)((start >> 24) & 0xFF);
            e[12] = (UINT8)(size & 0xFF);          e[13] = (UINT8)((size >> 8) & 0xFF);
            e[14] = (UINT8)((size >> 16) & 0xFF);  e[15] = (UINT8)((size >> 24) & 0xFF);
            mbr[510] = 0x55; mbr[511] = 0xAA;
            ok = TRUE;
        }

        if (ok) {
            s = uefi_call_wrapper(bio->WriteBlocks, 5, bio, bio->Media->MediaId, 0, 512, mbr);
            if (EFI_ERROR(s)) { Print(L"запись не удалась "); pr_status(s); Print(L"\r\n"); return; }
            Print(L"готово (проверка: rdisk info %d)\r\n", idx);
        }
        return;
    }

    Print(L"rdisk: неизвестная подкоманда\r\n");
}

/* ==================================================================
 * GUI — проводник + блокнот (текстовый оконный режим)
 * ================================================================== */
static VOID GuiBrowser(VOID) {
    CHAR16 names[64][256];
    BOOLEAN isdir[64];
    UINTN cnt, sel, i, idx;
    EFI_INPUT_KEY k;
    EFI_FILE_PROTOCOL *d;

    while (1) {
        cnt = 0; sel = 0;
        d = gDir;
        if (d) {
            uefi_call_wrapper(d->SetPosition, 2, d, 0);
            while (cnt < 64) {
                UINT8 buf[1024];
                UINTN sz = sizeof(buf);
                if (EFI_ERROR(uefi_call_wrapper(d->Read, 3, d, &sz, buf)) || sz == 0) break;
                EFI_FILE_INFO *fi = (EFI_FILE_INFO *)buf;
                if (scmp(fi->FileName, L".") == 0 || scmp(fi->FileName, L"..") == 0) continue;
                scpy(names[cnt], fi->FileName);
                isdir[cnt] = (fi->Attribute & EFI_FILE_DIRECTORY) != 0;
                cnt++;
            }
        }
        while (1) {
            uefi_call_wrapper(gST->ConOut->SetAttribute, 2, gST->ConOut, EFI_TEXT_ATTR(15, 1));
            uefi_call_wrapper(gST->ConOut->ClearScreen, 1, gST->ConOut);
            uefi_call_wrapper(gST->ConOut->SetAttribute, 2, gST->ConOut, EFI_TEXT_ATTR(15, 4));
            uefi_call_wrapper(gST->ConOut->SetCursorPosition, 3, gST->ConOut, 0, 0);
            Print(L" ПРОВОДНИК: fs%d:%s ", gCurV, gCwd);
            uefi_call_wrapper(gST->ConOut->SetAttribute, 2, gST->ConOut, EFI_TEXT_ATTR(15, 1));
            for (i = 0; i < cnt; i++) {
                if (i > 18) break;
                uefi_call_wrapper(gST->ConOut->SetCursorPosition, 3, gST->ConOut, 2, i + 2);
                uefi_call_wrapper(gST->ConOut->SetAttribute, 2, gST->ConOut,
                                  i == sel ? EFI_TEXT_ATTR(0, 14) : EFI_TEXT_ATTR(15, 1));
                Print(L"%s%s", names[i], isdir[i] ? L"/" : L"");
            }
            uefi_call_wrapper(gST->ConOut->SetAttribute, 2, gST->ConOut, EFI_TEXT_ATTR(15, 4));
            uefi_call_wrapper(gST->ConOut->SetCursorPosition, 3, gST->ConOut, 0, 22);
            Print(L" стрелки-выбор, Enter-открыть, E-редактировать, Esc-выход ");
            uefi_call_wrapper(gBS->WaitForEvent, 3, 1, &gST->ConIn->WaitForKey, &idx);
            if (uefi_call_wrapper(gST->ConIn->ReadKeyStroke, 2, gST->ConIn, &k) != EFI_SUCCESS) continue;
            if (k.ScanCode == SCAN_ESC) return;
            if (k.ScanCode == SCAN_UP && sel > 0) { sel--; continue; }
            if (k.ScanCode == SCAN_DOWN && sel + 1 < cnt) { sel++; continue; }
            if (k.UnicodeChar == L'\r' && cnt > 0) {
                if (isdir[sel]) {
                    CHAR16 full[512];
                    scpy(full, gCwd);
                    if (slen(full) > 1) scat(full, L"\\");
                    scat(full, names[sel]);
                    NormalizePath(full);
                    CmdCd(full);
                }
                break;
            }
            if ((k.UnicodeChar == L'e' || k.UnicodeChar == L'E') && cnt > 0) {
                CHAR16 full[512];
                scpy(full, gCwd);
                if (slen(full) > 1) scat(full, L"\\");
                scat(full, names[sel]);
                CmdEdit(full);
                break;
            }
        }
    }
}

static VOID GuiNotepad(VOID) {
    CHAR16 text[24][256];
    UINTN cnt = 1, cur = 0, col = 0, i, idx;
    EFI_INPUT_KEY k;

    text[0][0] = 0;
    while (1) {
        uefi_call_wrapper(gST->ConOut->SetAttribute, 2, gST->ConOut, EFI_TEXT_ATTR(15, 1));
        uefi_call_wrapper(gST->ConOut->ClearScreen, 1, gST->ConOut);
        uefi_call_wrapper(gST->ConOut->SetAttribute, 2, gST->ConOut, EFI_TEXT_ATTR(15, 4));
        uefi_call_wrapper(gST->ConOut->SetCursorPosition, 3, gST->ConOut, 0, 0);
        Print(L" БЛОКНОТ  Esc=выход ");
        uefi_call_wrapper(gST->ConOut->SetAttribute, 2, gST->ConOut, EFI_TEXT_ATTR(15, 1));
        for (i = 0; i < cnt; i++) {
            if (i > 20) break;
            uefi_call_wrapper(gST->ConOut->SetCursorPosition, 3, gST->ConOut, 1, i + 2);
            uefi_call_wrapper(gST->ConOut->SetAttribute, 2, gST->ConOut,
                              i == cur ? EFI_TEXT_ATTR(0, 14) : EFI_TEXT_ATTR(15, 1));
            Print(L"%s", text[i]);
        }
        uefi_call_wrapper(gST->ConOut->SetCursorPosition, 3, gST->ConOut,
                          col + 1 < 78 ? col + 1 : 78, cur + 2 < 22 ? cur + 2 : 22);
        uefi_call_wrapper(gBS->WaitForEvent, 3, 1, &gST->ConIn->WaitForKey, &idx);
        if (uefi_call_wrapper(gST->ConIn->ReadKeyStroke, 2, gST->ConIn, &k) != EFI_SUCCESS) continue;

        if (k.ScanCode == SCAN_ESC) {
            CHAR16 conf[16], name[64];
            EFI_FILE_PROTOCOL *root = NULL, *f = NULL;
            UINTN p = 0, sz, i2;
            UINT8 *out;
            uefi_call_wrapper(gST->ConOut->SetCursorPosition, 3, gST->ConOut, 0, 23);
            Print(L"сохранить? (y/n): ");
            readline(conf, 16);
            if (conf[0] != L'y' && conf[0] != L'Y') return;
            Print(L"имя файла: ");
            readline(name, sizeof(name) / sizeof(CHAR16));
            if (slen(name) == 0) return;
            {
                UINTN total = 0;
                for (i2 = 0; i2 < cnt; i2++) total += slen(text[i2]) + 1;
                uefi_call_wrapper(gBS->AllocatePool, 3, EfiLoaderData, total + 1, (VOID **)&out);
                for (i2 = 0; i2 < cnt; i2++) {
                    UINTN j;
                    for (j = 0; text[i2][j]; j++) out[p++] = (UINT8)text[i2][j];
                    out[p++] = '\n';
                }
                OpenRoot(gCurV, &root);
                {
                    CHAR16 full[512];
                    scpy(full, gCwd);
                    if (slen(full) > 1) scat(full, L"\\");
                    scat(full, name);
                    uefi_call_wrapper(root->Open, 5, root, &f, full,
                                      EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_CREATE, 0);
                }
                if (f) {
                    sz = p;
                    uefi_call_wrapper(f->Write, 3, f, &sz, out);
                    uefi_call_wrapper(f->Close, 1, f);
                    Print(L"сохранено\r\n");
                }
                uefi_call_wrapper(gBS->FreePool, 2, out);
                if (root) uefi_call_wrapper(root->Close, 1, root);
            }
            return;
        }
        if (k.ScanCode == SCAN_UP && cur > 0) { cur--; col = slen(text[cur]); continue; }
        if (k.ScanCode == SCAN_DOWN && cur < cnt - 1) { cur++; col = slen(text[cur]); continue; }
        if (k.UnicodeChar == L'\r') {
            if (cnt < 24) { cur = cnt; cnt++; col = 0; text[cur][0] = 0; }
            continue;
        }
        if (k.UnicodeChar == 0x08) {
            if (col > 0) { col--; text[cur][col] = 0; }
            else if (cur > 0) { cur--; col = slen(text[cur]); }
            continue;
        }
        if (k.UnicodeChar >= 32 && col < 250) {
            text[cur][col] = k.UnicodeChar;
            col++;
            text[cur][col] = 0;
        }
    }
}

static VOID CmdGui(CHAR16 *arg) {
    if (scmp(arg, L"edit") == 0 || scmp(arg, L"notepad") == 0) { GuiNotepad(); return; }
    GuiBrowser();
}

/* ==================================================================
 * help / main
 * ================================================================== */
static VOID CmdHelp(VOID) {
    Print(L"Команды:\r\n");
    Print(L"  drives        все устройства: тома, диски, SD/USB, сеть\r\n");
    Print(L"  ls [путь]     список файлов\r\n");
    Print(L"  cd [путь]     смена каталога (cd .., cd fs1:)\r\n");
    Print(L"  mkdir <имя>   создать каталог\r\n");
    Print(L"  rmdir <имя>   удалить пустой каталог\r\n");
    Print(L"  del <файл>    удалить файл\r\n");
    Print(L"  edit <файл>   построчный редактор\r\n");
    Print(L"  boot fsN      загрузить EFI-образ с диска/флешки/SD\r\n");
    Print(L"  boot <файл.efi>  загрузить конкретный образ\r\n");
    Print(L"  wget tftp://IP/файл  скачать файл (TFTP)\r\n");
    Print(L"  connect       подключение по проводу (DHCP)\r\n");
    Print(L"  login         Wi-Fi адаптеры\r\n");
    Print(L"  rdisk list|info|new|del|add   редактор разделов (MBR)\r\n");
    Print(L"  gui [edit]    проводник / блокнот\r\n");
    Print(L"  clear  help  exit\r\n");
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    CHAR16 line[512];
    UINTN i;

    InitializeLib(ImageHandle, SystemTable);
    gST = SystemTable;
    gBS = SystemTable->BootServices;
    gImage = ImageHandle;

    InitVolumes();

    uefi_call_wrapper(gST->ConOut->ClearScreen, 1, gST->ConOut);
    Print(L"============================================\r\n");
    Print(L"  EFI Shell Mini (GNU-EFI)\r\n");
    Print(L"  help — список команд, drives — устройства\r\n");
    Print(L"============================================\r\n");

    while (1) {
        CHAR16 cmd[64];
        CHAR16 *args, *p = line;
        Print(L"fs%d:%s> ", gCurV, gCwd);
        readline(line, sizeof(line) / sizeof(CHAR16));
        if (slen(line) == 0) continue;
        while (*p == L' ') p++;
        for (i = 0; *p && *p != L' ' && i < 63; i++) cmd[i] = *p++;
        cmd[i] = 0;
        while (*p == L' ') p++;
        args = p;

        if (scmp(cmd, L"help") == 0)         CmdHelp();
        else if (scmp(cmd, L"exit") == 0)    return EFI_SUCCESS;
        else if (scmp(cmd, L"clear") == 0)   uefi_call_wrapper(gST->ConOut->ClearScreen, 1, gST->ConOut);
        else if (scmp(cmd, L"drives") == 0)  CmdDrives();
        else if (scmp(cmd, L"ls") == 0)      CmdLs(args);
        else if (scmp(cmd, L"cd") == 0)      CmdCd(args);
        else if (scmp(cmd, L"mkdir") == 0)   CmdMkdir(args);
        else if (scmp(cmd, L"rmdir") == 0)   DeleteEntry(args, L"rmdir");
        else if (scmp(cmd, L"del") == 0)     DeleteEntry(args, L"del");
        else if (scmp(cmd, L"edit") == 0)    CmdEdit(args);
        else if (scmp(cmd, L"boot") == 0)    CmdBoot(args);
        else if (scmp(cmd, L"wget") == 0)    CmdWget(args);
        else if (scmp(cmd, L"connect") == 0) CmdConnect();
        else if (scmp(cmd, L"login") == 0)   CmdLogin();
        else if (scmp(cmd, L"rdisk") == 0)   CmdRdisk(args);
        else if (scmp(cmd, L"gui") == 0)     CmdGui(args);
        else Print(L"неизвестная команда: %s (help — список)\r\n", cmd);
    }
}
