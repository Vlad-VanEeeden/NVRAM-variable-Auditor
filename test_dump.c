#include <Uefi.h>
#include <Guid/ImageAuthentication.h>
#include <Library/UefiLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/BaseCryptLib.h>
#include <Library/BaseMemoryLib.h>

EFI_STATUS
EFIAPI
EntryPoint(
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE* SystemTable
);

EFI_STATUS
kekenum(
  UINTN* EntryCount
)
{
  // C89 requirement in EDK2 (annoying)
  EFI_STATUS          Status;
  UINT32              Attributes = 0;
  UINTN               DataSize = 0;
  VOID* DataBuffer = NULL;
  EFI_SIGNATURE_LIST* SigList = NULL;
  UINTN               Remaining = 0;
  UINTN               Count = 0;
  UINTN               i = 0;
  UINTN               j = 0;
  UINTN               SigCount = 0;
  UINT8* SigData = NULL;
  UINTN               HeaderSize = 0;
  UINTN               SubjectSize = 0;
  UINT8* Subject = NULL;
  VOID* X509Cert = NULL;
  UINT8* CertData = NULL;
  UINTN               CertSize = 0;
  EFI_SIGNATURE_DATA* Entry = NULL;
  UINT8* CertIssuer = NULL;
  UINTN               CertIssuerSize = 0;

  *EntryCount = 0;

  // First call is needed to get the buffer size
  Status = gRT->GetVariable(L"KEK", &gEfiGlobalVariableGuid, &Attributes, &DataSize, NULL);
  if (Status != EFI_BUFFER_TOO_SMALL) {
    return Status;
  }

  DataBuffer = AllocatePool(DataSize);
  if (DataBuffer == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  // Second call actually retrieves the data from the GetVariable function
  Status = gRT->GetVariable(L"KEK", &gEfiGlobalVariableGuid, &Attributes, &DataSize, DataBuffer);
  if (EFI_ERROR(Status)) {
    FreePool(DataBuffer);
    return Status;
  }

  // Parse signature lists
  SigList = (EFI_SIGNATURE_LIST*)DataBuffer;
  Remaining = DataSize;

  while (Remaining >= sizeof(EFI_SIGNATURE_LIST)) {

    // Validity check
    if (SigList->SignatureListSize < sizeof(EFI_SIGNATURE_LIST) ||
      SigList->SignatureListSize > Remaining)
    {
      break;
    }

    HeaderSize = sizeof(EFI_SIGNATURE_LIST) + SigList->SignatureHeaderSize;

    // Count signatures in this list
    if (SigList->SignatureListSize > HeaderSize && SigList->SignatureSize > 0) {
      SigCount = (SigList->SignatureListSize - HeaderSize) / SigList->SignatureSize;
      Count += SigCount;
    }
    else {
      SigCount = 0;
    }

    // Signature data starts immediately after the header
    SigData = (UINT8*)SigList + HeaderSize;

    for (i = 0; i < SigCount; i++) {
      Entry = (EFI_SIGNATURE_DATA*)SigData;
      CertData = Entry->SignatureData;
      CertSize = SigList->SignatureSize - sizeof(EFI_GUID);

      if (CompareGuid(&SigList->SignatureType, &gEfiCertX509Guid)) {

        X509Cert = NULL;
        if (X509ConstructCertificate(CertData, CertSize, (UINT8**)&X509Cert)) {

          // ---- Subject dump ----
          SubjectSize = 0;
          X509GetSubjectName(CertData, CertSize, NULL, &SubjectSize);
          Subject = AllocatePool(SubjectSize);
          if (Subject != NULL) {
            if (X509GetSubjectName(CertData, CertSize, Subject, &SubjectSize)) {
              Print(L"Subject DER (%d bytes):\n", SubjectSize);
              for (j = 0; j < SubjectSize; j++) {
                Print(L"0x%02x, ", Subject[j]);
              }
              Print(L"\n");
            }
            FreePool(Subject);
            Subject = NULL;
          }

          // ---- Issuer dump ----
          CertIssuerSize = 0;
          X509GetIssuerName(CertData, CertSize, NULL, &CertIssuerSize);
          CertIssuer = AllocatePool(CertIssuerSize);
          if (CertIssuer != NULL) {
            if (X509GetIssuerName(CertData, CertSize, CertIssuer, &CertIssuerSize)) {
              Print(L"Issuer DER (%d bytes):\n", CertIssuerSize);
              for (j = 0; j < CertIssuerSize; j++) {
                Print(L"0x%02x, ", CertIssuer[j]);
              }
              Print(L"\n");
            }
            FreePool(CertIssuer);
            CertIssuer = NULL;
          }

          X509Free(X509Cert);
          X509Cert = NULL;
        }
      }

      SigData += SigList->SignatureSize;
    }

    // Advance to next EFI_SIGNATURE_LIST
    Remaining -= SigList->SignatureListSize;
    SigList = (EFI_SIGNATURE_LIST*)((UINT8*)SigList + SigList->SignatureListSize);
  }

  *EntryCount = Count;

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
  EFI_STATUS  Status;
  UINTN       EntryCount = 0;

  Status = kekenum(&EntryCount);
  if (EFI_ERROR(Status)) {
    Print(L"KEK enumeration failed: %r\n", Status);
    return Status;
  }

  Print(L"KEK entries found: %d\n", EntryCount);
  return EFI_SUCCESS;
}
