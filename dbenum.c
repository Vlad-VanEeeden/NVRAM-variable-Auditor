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
// Set to TRUE to print every digest/subject (baseline-rebuild mode).
// Set to FALSE to go back to OK/UNKNOWN classification against DbBaseline[].
//
STATIC CONST BOOLEAN DumpMode = FALSE;

//
// Baseline SHA-256 hashes of trusted certs.
//
// NOTE: these 6 entries were captured directly from this machine's "db"
// variable via DumpMode on 2026-06-21. They are NOT independently verified
// against Microsoft's published thumbprints - they're "whatever was present
// at time of capture." Treat this as a starting baseline only. If this
// machine's db was already compromised before the dump, these hashes would
// just enshrine the compromise as "trusted." Recommend cross-checking each
// digest against a known-good reference (e.g. Microsoft's published KEK/db
// update packages) before relying on this for real attestation.
//
STATIC CONST UINT8 DbBaseline[][32] = {
  // Entry 0 - CertSize=975, SubjectSize=79 (subject name not decoded - see note above)
  {
    0xD4, 0x84, 0x73, 0x9D, 0xDD, 0x38, 0xE1, 0xB3,
    0x81, 0x17, 0xCE, 0xC2, 0x09, 0xB7, 0xED, 0x12,
    0x5F, 0x61, 0x93, 0x30, 0x52, 0xFE, 0x1F, 0x8A,
    0x42, 0xFB, 0xB9, 0x5D, 0x38, 0x01, 0x71, 0x87
  },
  // Entry 1 - CertSize=955, SubjectSize=116
  {
    0x3B, 0x70, 0x73, 0xDC, 0x02, 0x32, 0x19, 0x14,
    0x5F, 0xF3, 0x3B, 0x51, 0x5F, 0xB0, 0xB9, 0xE1,
    0xC1, 0x95, 0xE8, 0x1E, 0x3A, 0x8A, 0x72, 0x6D,
    0x13, 0xFA, 0x75, 0x84, 0x08, 0x20, 0x40, 0x91
  },
  // Entry 2 - CertSize=1556, SubjectSize=132
  {
    0x48, 0xE9, 0x9B, 0x99, 0x1F, 0x57, 0xFC, 0x52,
    0xF7, 0x61, 0x49, 0x59, 0x9B, 0xFF, 0x0A, 0x58,
    0xC4, 0x71, 0x54, 0x22, 0x9B, 0x9F, 0x8D, 0x60,
    0x3A, 0xC4, 0x0D, 0x35, 0x00, 0x24, 0x85, 0x07
  },
  // Entry 3 - CertSize=1499, SubjectSize=135
  {
    0xE8, 0xE9, 0x5F, 0x07, 0x33, 0xA5, 0x5E, 0x8B,
    0xAD, 0x7B, 0xE0, 0xA1, 0x41, 0x3E, 0xE2, 0x3C,
    0x51, 0xFC, 0xEA, 0x64, 0xB3, 0xC8, 0xFA, 0x6A,
    0x78, 0x69, 0x35, 0xFD, 0xDC, 0xC7, 0x19, 0x61
  },
  // Entry 4 - CertSize=1454, SubjectSize=78
  {
    0x07, 0x6F, 0x1F, 0xEA, 0x90, 0xAC, 0x29, 0x15,
    0x5E, 0xBF, 0x77, 0xC1, 0x76, 0x82, 0xF7, 0x5F,
    0x1F, 0xDD, 0x1B, 0xE1, 0x96, 0xDA, 0x30, 0x2D,
    0xC8, 0x46, 0x1E, 0x35, 0x0A, 0x9A, 0xE3, 0x30
  },
  // Entry 5 - CertSize=1448, SubjectSize=80
  {
    0xF6, 0x12, 0x4E, 0x34, 0x12, 0x5B, 0xEE, 0x3F,
    0xE6, 0xD7, 0x9A, 0x57, 0x4E, 0xAA, 0x7B, 0x91,
    0xC0, 0xE7, 0xBD, 0x9D, 0x92, 0x9C, 0x1A, 0x32,
    0x11, 0x78, 0xEF, 0xD6, 0x11, 0xDA, 0xD9, 0x01
  }
};

STATIC CONST UINTN DbBaselineCount = sizeof(DbBaseline) / sizeof(DbBaseline[0]);

STATIC
VOID
PrintGuid(
  IN CONST EFI_GUID* Guid
)
{
  Print(L"%g", Guid);
}

STATIC
BOOLEAN
IsInBaseline(
  IN CONST UINT8* CertData,
  IN UINTN        CertSize,
  OUT UINT8        OutDigest[32] OPTIONAL
)
{
  UINT8 Digest[32];
  UINTN i;

  if (!Sha256HashAll(CertData, CertSize, Digest)) {
    return FALSE;
  }

  if (OutDigest != NULL) {
    CopyMem(OutDigest, Digest, sizeof(Digest));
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
  UINT8               Digest[32];
  BOOLEAN             DigestOk;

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

  if (DumpMode) {
    Print(L"db: raw variable size = %u bytes, Attributes = 0x%08x\n",
      (UINT32)DataSize, Attributes);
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
      if (DumpMode) {
        Print(L"db: [WARN] malformed SignatureListSize (%u), stopping parse\n",
          (UINT32)SigList->SignatureListSize);
      }
      break;
    }

    if (SigList->SignatureHeaderSize > SigList->SignatureListSize) {
      // Malformed header
      if (DumpMode) {
        Print(L"db: [WARN] malformed SignatureHeaderSize, stopping parse\n");
      }
      break;
    }

    HeaderSize = sizeof(EFI_SIGNATURE_LIST) + SigList->SignatureHeaderSize;

    if (DumpMode) {
      Print(L"db: --- SignatureList: Type=");
      PrintGuid(&SigList->SignatureType);
      Print(L" ListSize=%u SigSize=%u HeaderSize=%u\n",
        (UINT32)SigList->SignatureListSize,
        (UINT32)SigList->SignatureSize,
        (UINT32)SigList->SignatureHeaderSize);
    }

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
        if (DumpMode) {
          Print(L"db:   [%u] skipped, SignatureSize (%u) <= sizeof(EFI_GUID)\n",
            (UINT32)i, (UINT32)SigList->SignatureSize);
        }
        SigData += SigList->SignatureSize;
        continue;
      }

      CertData = Entry->SignatureData;
      CertSize = SigList->SignatureSize - sizeof(EFI_GUID);

      DigestOk = IsInBaseline(CertData, CertSize, Digest);

      if (DumpMode) {
        UINTN j;

        Print(L"db:   [%u] OwnerGuid=", (UINT32)i);
        PrintGuid(&Entry->SignatureOwner);
        Print(L" CertSize=%u\n", (UINT32)CertSize);

        Print(L"db:       SHA256=");
        for (j = 0; j < sizeof(Digest); j++) {
          Print(L"%02x", Digest[j]);
        }
        Print(L"\n");

        if (CompareGuid(&SigList->SignatureType, &gEfiCertX509Guid)) {
          SubjectSize = 0;
          //
          // NOTE: some BaseCryptLib/OpenSSL builds return FALSE on this
          // sizing call even though SubjectSize is populated correctly.
          // Don't gate on the return value here - only check SubjectSize.
          //
          X509GetSubjectName(CertData, CertSize, NULL, &SubjectSize);
          if (SubjectSize > 0) {
            Subject = AllocatePool(SubjectSize);
            if (Subject != NULL) {
              if (X509GetSubjectName(CertData, CertSize, Subject, &SubjectSize)) {
                Print(L"db:       Subject=%a\n", Subject);
              }
              else {
                Print(L"db:       Subject parse failed (X509GetSubjectName returned FALSE)\n");
              }
              FreePool(Subject);
              Subject = NULL;
            }
            else {
              Print(L"db:       Subject alloc failed (%u bytes)\n", (UINT32)SubjectSize);
            }
          }
          else {
            Print(L"db:       Subject size query failed (SubjectSize=%u)\n", (UINT32)SubjectSize);
          }
        }
        else {
          Print(L"db:       Non-X.509 entry, subject not applicable\n");
        }

        Print(L"db:       BaselineMatch=%a\n", DigestOk ? "YES" : "no");
      }
      else {
        if (DigestOk) {
          Print(L"db: [OK] Cert is in baseline\n");
          KnownCount++;
        }
        else {
          if (CompareGuid(&SigList->SignatureType, &gEfiCertX509Guid)) {
            SubjectSize = 0;
            //
            // NOTE: some BaseCryptLib/OpenSSL builds return FALSE on this
            // sizing call even though SubjectSize is populated correctly.
            // Don't gate on the return value here - only check SubjectSize.
            //
            X509GetSubjectName(CertData, CertSize, NULL, &SubjectSize);
            if (SubjectSize > 0) {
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
      }

      if (DumpMode) {
        if (DigestOk) {
          KnownCount++;
        }
        else {
          UnknownCount++;
        }
      }

      SigData += SigList->SignatureSize;
    }

    Remaining -= SigList->SignatureListSize;
    SigList = (EFI_SIGNATURE_LIST*)((UINT8*)SigList + SigList->SignatureListSize);
  }

  if (!DumpMode) {
    if (UnknownCount > 0) {
      Print(L"db: [ALERT] %u unknown cert(s) found - possible rogue additions\n", (UINT32)UnknownCount);
    }

    if (KnownCount != DbBaselineCount) {
      Print(L"db: [ALERT] Expected %u baseline certs, found %u\n",
        (UINT32)DbBaselineCount,
        (UINT32)KnownCount);
    }

    if (KnownCount == DbBaselineCount && UnknownCount == 0) {
      Print(L"db: [OK] All %u baseline certs present, no unknown entries\n", (UINT32)DbBaselineCount);
    }
  }
  else {
    Print(L"db: --- dump complete: %u total entries (%u matched baseline, %u did not)\n",
      (UINT32)Count, (UINT32)KnownCount, (UINT32)UnknownCount);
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
