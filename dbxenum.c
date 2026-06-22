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


STATIC CONST BOOLEAN DumpMode = TRUE;

STATIC CONST UINT8 DbxBaseline[][32] = {
  { 0x00 }
};


STATIC CONST UINTN DbxBaselineCount = 0;


STATIC BOOLEAN BaselineMatched[1];

STATIC
VOID
PrintGuid(
  IN CONST EFI_GUID* Guid
)
{
  Print(L"%g", Guid);
}

STATIC
UINTN
FindInBaseline(
  IN CONST UINT8 Digest[32]
)
{
  UINTN i;

  for (i = 0; i < DbxBaselineCount; i++) {
    if (CompareMem(Digest, DbxBaseline[i], 32) == 0) {
      return i;
    }
  }
  return (UINTN)-1;
}

EFI_STATUS
dbxenum(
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
  UINT8* EntryData;
  UINTN               EntryDataSize;
  EFI_SIGNATURE_DATA* Entry;
  UINTN               MatchedCount;
  UINTN               NewCount;
  UINTN               BaselineIndex;
  UINT8               Digest[32];
  BOOLEAN             IsHashType;
  BOOLEAN             IsCertType;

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
  EntryData = NULL;
  EntryDataSize = 0;
  Entry = NULL;
  MatchedCount = 0;
  NewCount = 0;
  BaselineIndex = 0;
  IsHashType = FALSE;
  IsCertType = FALSE;

  if (EntryCount == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  *EntryCount = 0;

  for (i = 0; i < DbxBaselineCount; i++) {
    BaselineMatched[i] = FALSE;
  }

  //
  // First call: get buffer size
  //
  Status = gRT->GetVariable(
    L"dbx",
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
    L"dbx",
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
    Print(L"dbx: raw variable size = %u bytes, Attributes = 0x%08x\n",
      (UINT32)DataSize, Attributes);
  }

 
  SigList = (EFI_SIGNATURE_LIST*)DataBuffer;
  Remaining = DataSize;

  while (Remaining >= sizeof(EFI_SIGNATURE_LIST)) {

    if (SigList->SignatureListSize < sizeof(EFI_SIGNATURE_LIST) ||
      SigList->SignatureListSize > Remaining) {
      if (DumpMode) {
        Print(L"dbx: [WARN] malformed SignatureListSize (%u), stopping parse\n",
          (UINT32)SigList->SignatureListSize);
      }
      break;
    }

    if (SigList->SignatureHeaderSize > SigList->SignatureListSize) {
      if (DumpMode) {
        Print(L"dbx: [WARN] malformed SignatureHeaderSize, stopping parse\n");
      }
      break;
    }

    HeaderSize = sizeof(EFI_SIGNATURE_LIST) + SigList->SignatureHeaderSize;

    IsHashType = CompareGuid(&SigList->SignatureType, &gEfiCertSha256Guid);
    IsCertType = CompareGuid(&SigList->SignatureType, &gEfiCertX509Guid);

    if (DumpMode) {
      Print(L"dbx: --- SignatureList: Type=");
      PrintGuid(&SigList->SignatureType);
      Print(L" (%a) ListSize=%u SigSize=%u HeaderSize=%u\n",
        IsHashType ? "SHA256" : (IsCertType ? "X509" : "other"),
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
        if (DumpMode) {
          Print(L"dbx:   [%u] skipped, SignatureSize (%u) <= sizeof(EFI_GUID)\n",
            (UINT32)i, (UINT32)SigList->SignatureSize);
        }
        SigData += SigList->SignatureSize;
        continue;
      }

      EntryData = Entry->SignatureData;
      EntryDataSize = SigList->SignatureSize - sizeof(EFI_GUID);

     
      if (IsHashType && EntryDataSize == 32) {
        CopyMem(Digest, EntryData, 32);
      }
      else {
        if (!Sha256HashAll(EntryData, EntryDataSize, Digest)) {
          if (DumpMode) {
            Print(L"dbx:   [%u] SHA256 hashing failed, skipping\n", (UINT32)i);
          }
          SigData += SigList->SignatureSize;
          continue;
        }
      }

      BaselineIndex = FindInBaseline(Digest);

      if (DumpMode) {
        UINTN j;

        Print(L"dbx:   [%u] OwnerGuid=", (UINT32)i);
        PrintGuid(&Entry->SignatureOwner);
        Print(L" EntryDataSize=%u\n", (UINT32)EntryDataSize);

        Print(L"dbx:       SHA256=");
        for (j = 0; j < sizeof(Digest); j++) {
          Print(L"%02x", Digest[j]);
        }
        Print(L"\n");

        if (IsCertType) {
          SubjectSize = 0;
          X509GetSubjectName(EntryData, EntryDataSize, NULL, &SubjectSize);
          if (SubjectSize > 0) {
            Subject = AllocatePool(SubjectSize);
            if (Subject != NULL) {
              if (X509GetSubjectName(EntryData, EntryDataSize, Subject, &SubjectSize)) {
                Print(L"dbx:       Subject=%a\n", Subject);
              }
              else {
                Print(L"dbx:       Subject parse failed\n");
              }
              FreePool(Subject);
              Subject = NULL;
            }
          }
          else {
            Print(L"dbx:       Subject size query failed\n");
          }
        }

        Print(L"dbx:       BaselineMatch=%a\n", (BaselineIndex != (UINTN)-1) ? "YES" : "no (new/untracked)");
      }
      else {
        if (BaselineIndex != (UINTN)-1) {
          BaselineMatched[BaselineIndex] = TRUE;
          MatchedCount++;
        }
        else {

          NewCount++;
        }
      }

      SigData += SigList->SignatureSize;
    }

    Remaining -= SigList->SignatureListSize;
    SigList = (EFI_SIGNATURE_LIST*)((UINT8*)SigList + SigList->SignatureListSize);
  }

  if (!DumpMode) {
    UINTN MissingCount;

    MissingCount = 0;
    for (i = 0; i < DbxBaselineCount; i++) {
      if (!BaselineMatched[i]) {
        UINTN j;
        Print(L"dbx: [ALERT] Expected revocation entry missing from dbx: ");
        for (j = 0; j < 32; j++) {
          Print(L"%02x", DbxBaseline[i][j]);
        }
        Print(L"\n");
        MissingCount++;
      }
    }

    if (NewCount > 0) {
      Print(L"dbx: [INFO] %u entr%a present in dbx but not in baseline (newer/untracked revocations)\n",
        (UINT32)NewCount, (NewCount == 1) ? "y" : "ies");
    }

    if (MissingCount > 0) {
      Print(L"dbx: [ALERT] %u expected revocation(s) missing - dbx is stale or incomplete\n",
        (UINT32)MissingCount);
    }
    else if (DbxBaselineCount > 0) {
      Print(L"dbx: [OK] All %u baseline revocations present\n", (UINT32)DbxBaselineCount);
    }
    else {
      Print(L"dbx: [WARN] DbxBaseline is empty - nothing to validate against. Run with DumpMode=TRUE to capture a baseline first.\n");
    }

    Print(L"dbx: --- summary: %u total entries, %u matched baseline, %u new/untracked, %u baseline entries missing\n",
      (UINT32)Count, (UINT32)MatchedCount, (UINT32)NewCount, (UINT32)MissingCount);
  }
  else {
    Print(L"dbx: --- dump complete: %u total entries\n", (UINT32)Count);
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
  return dbxenum(&EntryCount);
}
