/*
 * Copyright 2026 Xingbao contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Included by file.c after the upstream file modules.
 */

// Disk requests retain the caller's object attributes, access mask, create
// disposition and options. SbieDrv checks them before the filesystem sees them.
// Only named pipes and mailslots need the existing IPC namespace translation.
static NTSTATUS File_DirectCreate(
    HANDLE *FileHandle, ACCESS_MASK DesiredAccess,
    OBJECT_ATTRIBUTES *ObjectAttributes, IO_STATUS_BLOCK *IoStatusBlock,
    LARGE_INTEGER *AllocationSize, ULONG FileAttributes, ULONG ShareAccess,
    ULONG CreateDisposition, ULONG CreateOptions, void *EaBuffer, ULONG EaLength)
{
    ULONG LastError;
    THREAD_DATA *TlsData = Dll_GetTlsData(&LastError);
    NTSTATUS status;

    if (TlsData->file_NtCreateFile_lock || (CreateOptions & FILE_OPEN_BY_FILE_ID))
        return __sys_NtCreateFile(FileHandle, DesiredAccess, ObjectAttributes,
            IoStatusBlock, AllocationSize, FileAttributes, ShareAccess,
            CreateDisposition, CreateOptions, EaBuffer, EaLength);

    TlsData->file_NtCreateFile_lock = TRUE;
    Dll_PushTlsNameBuffer(TlsData);
    __try {
        WCHAR *TruePath, *CopyPath;
        ULONG FileFlags = 0;
        status = File_GetName(ObjectAttributes->RootDirectory,
            ObjectAttributes->ObjectName, &TruePath, &CopyPath, &FileFlags);
        if (NT_SUCCESS(status) && !(FileFlags & FGN_IS_BOXED_PATH)) {
            ULONG match = File_MatchPath(TruePath, &FileFlags);
            BOOLEAN write = (DesiredAccess & FILE_DENIED_ACCESS) != 0 ||
                CreateDisposition != FILE_OPEN || (CreateOptions & FILE_DELETE_ON_CLOSE);
            // Return an explicit permission error instead of the driver's
            // legacy "not found, use a copy" response. The driver independently
            // enforces the final resolved path, including direct system calls.
            if (PATH_IS_CLOSED(match) || (write && !PATH_IS_OPEN(match))) {
                status = STATUS_ACCESS_DENIED;
                __leave;
            }
        }
        if (status == STATUS_BAD_INITIAL_PC && TruePath) {
            const WCHAR *server = NULL;
            ULONG type = File_IsNamedPipe(TruePath, &server);
            if (type) {
                UNICODE_STRING name;
                OBJECT_ATTRIBUTES attributes = *ObjectAttributes;
                attributes.ObjectName = &name;
                attributes.RootDirectory = NULL;
                status = File_NtCreateFilePipe(FileHandle, DesiredAccess,
                    &attributes, ObjectAttributes->SecurityDescriptor,
                    ObjectAttributes->SecurityQualityOfService, IoStatusBlock,
                    ShareAccess, CreateDisposition, CreateOptions,
                    TruePath, type, server);
                __leave;
            }
        }
        // Name translation is not an authorization check. Let the kernel
        // resolve the original name, including relative names and reparse points.
        status = __sys_NtCreateFile(FileHandle, DesiredAccess, ObjectAttributes,
            IoStatusBlock, AllocationSize, FileAttributes, ShareAccess,
            CreateDisposition, CreateOptions, EaBuffer, EaLength);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    Dll_PopTlsNameBuffer(TlsData);
    TlsData->file_NtCreateFile_lock = FALSE;
    SetLastError(LastError);
    return status;
}
