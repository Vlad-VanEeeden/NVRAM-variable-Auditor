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

//
// Baseline SHA-256 hashes of trusted certs
//
STATIC CONST UINT8 DbBaseline[][32] = {
  // Microsoft Windows Production PCA 2011
  {
    0x8D, 0xB3, 0x84, 0x97, 0x56, 0x2B, 0x1D, 0xA3,
    0x22, 0xA3, 0x59, 0x27, 0x20, 0x89, 0x44, 0x35,
    0x46, 0x28, 0x54, 0x17, 0x0D, 0xA4, 0x43, 0x78,
    0x08, 0x9C, 0x6A, 0x11, 0x43, 0xA5, 0x99, 0xCE
  },
  // Microsoft Corporation UEFI CA 2011
  {
    0x45, 0xA0, 0xFA, 0x32, 0x60, 0x47, 0xE3, 0x73,
    0x94, 0xE7, 0x0B, 0xE9, 0x50, 0x62, 0xB2, 0x07,
    0x24, 0x51, 0x88, 0x4E, 0x96, 0xFC, 0x7A, 0xB2,
    0x4A, 0xA9, 0xCE, 0xD5, 0xE4, 0x08, 0xE5, 0x30
  },
  // Windows UEFI CA 2023
  {
    0x1E, 0xA8, 0xF0, 0x8E, 0x82, 0x6A, 0x2B, 0x5B,
    0x15, 0xEA, 0x3C, 0x9B, 0xFC, 0x15, 0xC9, 0x6E,
    0x24, 0x10, 0x11, 0xD1, 0xFD, 0xBF, 0xE8, 0x1A,
    0x9B, 0x34, 0x28, 0x71, 0xE5, 0x2B, 0x53, 0x3C
  },
  // Microsoft UEFI CA 2023
  {
    0x2A, 0x59, 0xA0, 0x22, 0xB0, 0x22, 0x58, 0xDF,
    0xC9, 0xBD, 0xAB, 0x63, 0x45, 0xD4, 0x0F, 0x00,
    0x6B, 0x2E, 0xDF, 0x91, 0x55, 0x1C, 0xA4, 0x9C,
    0x3B, 0x8A, 0x57, 0xB8, 0x0A, 0x51, 0x23, 0xBE
  },
  // Microsoft Option ROM UEFI CA 2023
  {
    0xF9, 0x2B, 0xAE, 0x4E, 0x3C, 0x6A, 0x17, 0xA9,
    0x23, 0x43, 0x0E, 0x5B, 0x9C, 0x1F, 0xD9, 0x2E,
    0x47, 0x3A, 0x8B, 0x2C, 0x19, 0x71, 0xDA, 0x4C,
    0xBE, 0x0C, 0x18, 0x51, 0x22, 0x1A, 0x9E, 0x0F
  }
};

STATIC CONST UINTN DbBaselineCount = sizeof(DbBaseline) / sizeof(DbBaseline[0]);

STATIC
BOOLEAN
IsInBaseline(
  IN CONST UINT8* CertData,
  IN UINTN        CertSize
)
{
  UINT8 Digest[32];
  UINTN i;

  if (!Sha256HashAll(CertData, CertSize, Digest)) {
    return FALSE;
  }

  for (i = 0; i < DbBaselineCount; i++) {
    if (CompareMem(Digest, DbBaseline[i], sizeof(Digest)) == 0) {
      return TRUE;
    }
  }
  return FALSE;
}

EFI_STATUS
dbenum(
  UINTN* EntryCount
)
{
  EFI_STATUS          Status;
  UINT32              Attributes;
  UINTN               DataSize;
  VOID* DataBuffer;
  EFI_SIGNATURE_LIST* SigList;
  UINTN               Remaining;
  UINTN               Count;
  UINTN               i;
  UINTN               SigCount;
  UINT8* SigData;
  UINTN               HeaderSize;
  UINTN               SubjectSize;
  UINT8* Subject;
  UINT8* CertData;
  UINTN               CertSize;
  EFI_SIGNATURE_DATA* Entry;
  UINTN               KnownCount;
  UINTN               UnknownCount;

  Attributes = 0;
  DataSize = 0;
  DataBuffer = NULL;
  SigList = NULL;
  Remaining = 0;
  Count = 0;
  SigCount = 0;
  SigData = NULL;
  HeaderSize = 0;
  SubjectSize = 0;
  Subject = NULL;
  CertData = NULL;
  CertSize = 0;
  Entry = NULL;
  KnownCount = 0;
  UnknownCount = 0;

  if (EntryCount == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  *EntryCount = 0;

  //
  // First call: get buffer size
  //
  Status = gRT->GetVariable(
    L"db",
    &gEfiImageSecurityDatabaseGuid,
    &Attributes,
    &DataSize,
    NULL
  );
  if (Status != EFI_BUFFER_TOO_SMALL) {
    return Status;
  }

  DataBuffer = AllocatePool(DataSize);
  if (DataBuffer == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  //
  // Second call: retrieve data
  //
  Status = gRT->GetVariable(
    L"db",
    &gEfiImageSecurityDatabaseGuid,
    &Attributes,
    &DataSize,
    DataBuffer
  );
  if (EFI_ERROR(Status)) {
    FreePool(DataBuffer);
    return Status;
  }

  //
  // Parse signature lists
  //
  SigList = (EFI_SIGNATURE_LIST*)DataBuffer;
  Remaining = DataSize;

  while (Remaining >= sizeof(EFI_SIGNATURE_LIST)) {

    if (SigList->SignatureListSize < sizeof(EFI_SIGNATURE_LIST) ||
      SigList->SignatureListSize > Remaining) {
      // Malformed list
      break;
    }

    if (SigList->SignatureHeaderSize > SigList->SignatureListSize) {
      // Malformed header
      break;
    }

    HeaderSize = sizeof(EFI_SIGNATURE_LIST) + SigList->SignatureHeaderSize;

    if (SigList->SignatureListSize <= HeaderSize ||
      SigList->SignatureSize == 0) {
      SigCount = 0;
    }
    else {
      SigCount = (SigList->SignatureListSize - HeaderSize) / SigList->SignatureSize;
      Count += SigCount;
    }

    SigData = (UINT8*)SigList + HeaderSize;

    for (i = 0; i < SigCount; i++) {
      Entry = (EFI_SIGNATURE_DATA*)SigData;

      if (SigList->SignatureSize <= sizeof(EFI_GUID)) {
        // Not enough room for data beyond the owner GUID
        SigData += SigList->SignatureSize;
        continue;
      }

      CertData = Entry->SignatureData;
      CertSize = SigList->SignatureSize - sizeof(EFI_GUID);

      if (IsInBaseline(CertData, CertSize)) {
        Print(L"db: [OK] Cert is in baseline\n");
        KnownCount++;
      }
      else {
        //
        // Only try to parse subject if this is an X.509 cert
        //
        if (CompareGuid(&SigList->SignatureType, &gEfiCertX509Guid)) {
          SubjectSize = 0;
          if (X509GetSubjectName(CertData, CertSize, NULL, &SubjectSize) && SubjectSize > 0) {
            Subject = AllocatePool(SubjectSize);
            if (Subject != NULL) {
              if (X509GetSubjectName(CertData, CertSize, Subject, &SubjectSize)) {
                Print(L"db: [UNKNOWN] Subject: %a\n", Subject);
              }
              else {
                Print(L"db: [UNKNOWN] X.509 subject parse failed\n");
              }
              FreePool(Subject);
              Subject = NULL;
            }
          }
          else {
            Print(L"db: [UNKNOWN] X.509 subject size query failed\n");
          }
        }
        else {
          Print(L"db: [UNKNOWN] Non-X.509 entry (SignatureType not gEfiCertX509Guid)\n");
        }

        UnknownCount++;
      }

      SigData += SigList->SignatureSize;
    }

    Remaining -= SigList->SignatureListSize;
    SigList = (EFI_SIGNATURE_LIST*)((UINT8*)SigList + SigList->SignatureListSize);
  }

  if (UnknownCount > 0) {
    Print(L"db: [ALERT] %u unknown cert(s) found ? possible rogue additions\n", (UINT32)UnknownCount);
  }

  if (KnownCount != DbBaselineCount) {
    Print(L"db: [ALERT] Expected %u baseline certs, found %u\n",
      (UINT32)DbBaselineCount,
      (UINT32)KnownCount);
  }

  if (KnownCount == DbBaselineCount && UnknownCount == 0) {
    Print(L"db: [OK] All %u baseline certs present, no unknown entries\n", (UINT32)DbBaselineCount);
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
  UINTN EntryCount;
  return dbenum(&EntryCount);
}
