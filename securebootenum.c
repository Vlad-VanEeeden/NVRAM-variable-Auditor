#include <Uefi.h>
#include <Library/UefiLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Guid/GlobalVariable.h>

EFI_STATUS
EFIAPI
EntryPoint(
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE* SystemTable
);

EFI_STATUS
Securebootenum() {

  EFI_STATUS  Status;
  UINT8       SecureBootMode = 0;
  UINTN       DataSize = 0;
  VOID*        DataBuffer;
  DataSize = 0;

  Status = gRT->GetVariable(L"SecureBoot", &gEfiGlobalVariableGuid, NULL, &DataSize, NULL);
  if (Status != EFI_BUFFER_TOO_SMALL) {
    return EFI_OUT_OF_RESOURCES;
  }

  DataBuffer = AllocatePool(DataSize);
  if (DataBuffer == NULL) {
    return Status;
  }

  Status = gRT->GetVariable(L"SecureBoot", &gEfiGlobalVariableGuid, NULL, &DataSize, DataBuffer);
  if (EFI_ERROR(Status)) {
    FreePool(DataBuffer);
    return EFI_OUT_OF_RESOURCES;
  }

  SecureBootMode = *(UINT8*)DataBuffer;

  if (SecureBootMode == 1) {
    Print(L"SecureBoot is enabled");
  } else {
    Print(L"SecureBoot is disabled");
  }

  FreePool(DataBuffer);
  return EFI_SUCCESS;

}

EFI_STATUS
EFIAPI
EntryPoint(
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE* SystemTable
)
{
  return Securebootenum();
}

