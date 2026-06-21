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


STATIC CONST UINT8 MsKek2023SubjectIssuerDer[] = {
  0x30, 0x5C, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13,
  0x02, 0x55, 0x53, 0x31, 0x1E, 0x30, 0x1C, 0x06, 0x03, 0x55, 0x04, 0x0A,
  0x13, 0x15, 0x4D, 0x69, 0x63, 0x72, 0x6F, 0x73, 0x6F, 0x66, 0x74, 0x20,
  0x43, 0x6F, 0x72, 0x70, 0x6F, 0x72, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x31,
  0x2D, 0x30, 0x2B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x24, 0x4D, 0x69,
  0x63, 0x72, 0x6F, 0x73, 0x6F, 0x66, 0x74, 0x20, 0x43, 0x6F, 0x72, 0x70,
  0x6F, 0x72, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x20, 0x4B, 0x45, 0x4B, 0x20,
  0x32, 0x4B, 0x20, 0x43, 0x41, 0x20, 0x32, 0x30, 0x32, 0x33
};

STATIC CONST UINT8 MsKek2011SubjectIssuerDer[] = {
  0x30, 0x81, 0x80, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06,
  0x13, 0x02, 0x55, 0x53, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04,
  0x08, 0x13, 0x0A, 0x57, 0x61, 0x73, 0x68, 0x69, 0x6E, 0x67, 0x74, 0x6F,
  0x6E, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x07, 0x13, 0x07,
  0x52, 0x65, 0x64, 0x6D, 0x6F, 0x6E, 0x64, 0x31, 0x1E, 0x30, 0x1C, 0x06,
  0x03, 0x55, 0x04, 0x0A, 0x13, 0x15, 0x4D, 0x69, 0x63, 0x72, 0x6F, 0x73,
  0x6F, 0x66, 0x74, 0x20, 0x43, 0x6F, 0x72, 0x70, 0x6F, 0x72, 0x61, 0x74,
  0x69, 0x6F, 0x6E, 0x31, 0x2A, 0x30, 0x28, 0x06, 0x03, 0x55, 0x04, 0x03,
  0x13, 0x21, 0x4D, 0x69, 0x63, 0x72, 0x6F, 0x73, 0x6F, 0x66, 0x74, 0x20,
  0x43, 0x6F, 0x72, 0x70, 0x6F, 0x72, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x20,
  0x4B, 0x45, 0x4B, 0x20, 0x43, 0x41, 0x20, 0x32, 0x30, 0x31, 0x31
};

STATIC CONST UINT8 KEK2023Serial[] = {
  0x33, 0x00, 0x00, 0x00, 0x13, 0x14, 0x16, 0xB8, 0x61, 0x6D, 0x82, 0x82,
  0x4B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13
};

STATIC CONST UINT8 KEK2023NotBefore[] = "230112000000Z";
STATIC CONST UINT8 KEK2023NotAfter[] = "250112000000Z";


STATIC
BOOLEAN
IsKnownKekName(
  IN  UINT8* NameDer,
  IN  UINTN     NameDerSize,
  OUT BOOLEAN* MatchedIs2023
)
{
  if (NameDerSize == sizeof(MsKek2023SubjectIssuerDer) &&
    CompareMem(NameDer, MsKek2023SubjectIssuerDer, NameDerSize) == 0) {
    *MatchedIs2023 = TRUE;
    return TRUE;
  }

  if (NameDerSize == sizeof(MsKek2011SubjectIssuerDer) &&
    CompareMem(NameDer, MsKek2011SubjectIssuerDer, NameDerSize) == 0) {
    *MatchedIs2023 = FALSE;
    return TRUE;
  }

  return FALSE;
}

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
  UINT8* SerialNumber = NULL;
  UINTN               CertIssuerSize = 0;
  UINTN               SerialNumberSize = 0;
  UINTN               FromSize = 0;
  UINTN               ToSize = 0;
  UINT8* From = NULL;
  UINT8* To = NULL;
  BOOLEAN             SubjectOk = FALSE;
  BOOLEAN             IssuerOk = FALSE;
  BOOLEAN             Is2023 = FALSE;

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

          SubjectOk = FALSE;
          IssuerOk = FALSE;

          // ---- Subject check ----
          SubjectSize = 0;
          X509GetSubjectName(CertData, CertSize, NULL, &SubjectSize);
          Subject = AllocatePool(SubjectSize);
          if (Subject != NULL) {
            if (X509GetSubjectName(CertData, CertSize, Subject, &SubjectSize)) {
              SubjectOk = IsKnownKekName(Subject, SubjectSize, &Is2023);
              Print(SubjectOk ? L"Valid Subject\n" : L"Invalid Subject\n");
            }
            FreePool(Subject);
            Subject = NULL;
          }

          // ---- Issuer check ----
          CertIssuerSize = 0;
          X509GetIssuerName(CertData, CertSize, NULL, &CertIssuerSize);
          CertIssuer = AllocatePool(CertIssuerSize);
          if (CertIssuer != NULL) {
            if (X509GetIssuerName(CertData, CertSize, CertIssuer, &CertIssuerSize)) {
              IssuerOk = IsKnownKekName(CertIssuer, CertIssuerSize, &Is2023);
              Print(IssuerOk ? L"Valid Issuer\n" : L"Invalid Issuer\n");
            }
            FreePool(CertIssuer);
            CertIssuer = NULL;
          }

          // ---- Serial number check (only meaningful for the 2023 cert) ----
          if (SubjectOk && IssuerOk && Is2023) {
            SerialNumberSize = 0;
            X509GetSerialNumber(CertData, CertSize, NULL, &SerialNumberSize);
            SerialNumber = AllocatePool(SerialNumberSize);
            if (SerialNumber != NULL) {
              if (X509GetSerialNumber(CertData, CertSize, SerialNumber, &SerialNumberSize)) {
                if (SerialNumberSize == sizeof(KEK2023Serial) &&
                  CompareMem(SerialNumber, KEK2023Serial, sizeof(KEK2023Serial)) == 0) {
                  Print(L"Serial number is valid\n");
                }
                else {
                  Print(L"Serial number is invalid\n");
                }
              }
              FreePool(SerialNumber);
              SerialNumber = NULL;
            }

            //  Validity window check only needed for 2023 cert
            FromSize = 0;
            ToSize = 0;
            X509GetValidity(CertData, CertSize, NULL, &FromSize, NULL, &ToSize);
            From = AllocatePool(FromSize);
            To = AllocatePool(ToSize);
            if (From != NULL && To != NULL) {
              if (X509GetValidity(CertData, CertSize, From, &FromSize, To, &ToSize)) {
                if (CompareMem(From, KEK2023NotBefore, sizeof(KEK2023NotBefore) - 1) == 0 &&
                  CompareMem(To, KEK2023NotAfter, sizeof(KEK2023NotAfter) - 1) == 0) {
                  Print(L"Times are valid\n");
                }
                else {
                  Print(L"Times are not valid\n");
                }
              }
              FreePool(From);
              FreePool(To);
              From = NULL;
              To = NULL;
            }
          }

          X509Free(X509Cert);
          X509Cert = NULL;
        }
      }

      SigData += SigList->SignatureSize;
    }

    // move to next EFI_SIGNATURE_LIST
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
