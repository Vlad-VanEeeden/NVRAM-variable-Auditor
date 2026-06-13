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

  // Second call actually revetrieves the data from the GetVariable function 
  Status = gRT->GetVariable(L"KEK", &gEfiGlobalVariableGuid, &Attributes, &DataSize, DataBuffer);
  if (EFI_ERROR(Status)) {
    FreePool(DataBuffer);
    return Status;
  }

 
  // Parse signature lists
  SigList = (EFI_SIGNATURE_LIST*)DataBuffer; //casts SigList to point into the direct of the signature list in the data buffer
  Remaining = DataSize;

  while (Remaining >= sizeof(EFI_SIGNATURE_LIST)) {

    // Validity check
    if (SigList->SignatureListSize < sizeof(EFI_SIGNATURE_LIST) ||
      SigList->SignatureListSize > Remaining)
    {
      break;
    }

    // HeaderSize = fixed struct + optional extra header bytes
    //its kinda confusing because you would think that it HeaderSize = sizeof(EFI_SIGNATURE_LIST - the headear size
    //but beacuse the signature header size variable isn't part of the fixed struct is why it's added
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

          //Get subject name function 
          SubjectSize = 0;
          X509GetSubjectName(CertData, CertSize, NULL, &SubjectSize);

          Subject = AllocatePool(SubjectSize); //allocate more space similar to the GetVariable() function 
          if (Subject != NULL) {
            if (X509GetSubjectName(CertData, CertSize, Subject, &SubjectSize)) {
              if (AsciiStrnCmp((CHAR8*)Subject, "CN=Microsoft Corporation KEK CA 2023", SubjectSize) == 0) {
                Print(L"Valid Subject\n");
              } else {
                Print(L"Invalid Subject\n");
              }
            }
            FreePool(Subject);
            Subject = NULL;
          }

          //get issuer function 
          CertIssuerSize = 0;
          X509GetIssuerName(CertData, CertSize, NULL, &CertIssuerSize);

          CertIssuer = AllocatePool(CertIssuerSize);
          if (CertIssuer != NULL) {
            if (X509GetIssuerName(CertData, CertSize, CertIssuer, &CertIssuerSize)) {
              if (AsciiStrnCmp((CHAR8*)CertIssuer, "CN=Microsoft Corporation Third Party Marketplace Root 2023, O=Microsoft Corporation, C=US", CertIssuerSize) == 0) {
                Print(L"Valid Issuer\n");
              } else {

                Print(L"Invalid Issuer\n");
              }
            }
            FreePool(CertIssuer);
            CertIssuer = NULL;
            
          }

          //SerialNumberSize

          STATIC CONST UINT8 KEK2023Serial[] = {
            0x33, 0x00, 0x00, 0x00, 0x13, 0x14, 0x16, 0xb8, 0x61, 0x6d, 0x82, 0x82, 0x4b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13 };

          SerialNumberSize = 0;

          X509GetSerialNumber(CertData, CertSize, NULL, &SerialNumberSize);
          SerialNumber = AllocatePool(SerialNumberSize);
          if (SerialNumber != NULL) {
            if (X509GetSerialNumber(CertData, CertSize, SerialNumber, &SerialNumberSize)) {
              if ((SerialNumberSize) == sizeof(KEK2023Serial) && CompareMem(SerialNumber, KEK2023Serial, sizeof(KEK2023Serial)) == 0) {
                Print(L"Serial number is valid\n");
              } else {
                Print(L"Serial number is invalid\n");
              }
            }

            FreePool(SerialNumber);
            SerialNumber = NULL;

          }

         
          FromSize = 0;
          ToSize = 0;

          X509GetValidity(CertData, CertSize, NULL, &FromSize, NULL, &ToSize);
          From = AllocatePool(FromSize);
          To = AllocatePool(ToSize);
          if (From != NULL && To != NULL) {
            if (X509GetValidity(CertData, CertSize, From, &FromSize, To, &ToSize)) {
              STATIC CONST UINT8 KEK2023NotBefore[] = "230112000000Z";
              STATIC CONST UINT8 KEK2023NotAfter[] = "250112000000Z";

              if (CompareMem(From, KEK2023NotBefore, sizeof(KEK2023NotBefore) - 1) == 0 && CompareMem(To, KEK2023NotAfter, sizeof(KEK2023NotAfter) - 1) == 0) {
                Print(L"Times are valid\n");
              }
              else {
                Print(L"Time are not valid\n");
              }

            }
            FreePool(From);
            FreePool(To);
            From = NULL;
            To = NULL;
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




//typedef struct {
//  CHAR16* Name;
//  EFI_GUID Guid;
//} TEST_VAR;
//
//TEST_VAR VarsToTest[] = {
//    { L"BootOrder", EFI_GLOBAL_VARIABLE },
//    { L"Boot####",  EFI_GLOBAL_VARIABLE },
//    { L"DriverOrder", EFI_GLOBAL_VARIABLE },
//    { L"Driver####", EFI_GLOBAL_VARIABLE },
//    { L"PK", EFI_GLOBAL_VARIABLE},
//    { L"KEK", EFI_GLOBAL_VARIABLE},
//    { L"db", EFI_GLOBAL_VARIABLE},
//    { L"dbx", EFI_GLOBAL_VARIABLE},
//    { L"SecureBoot", EFI_GLOBAL_VARIABLE},
//};



//EFI_STATUS pkenum() {
//  EFI_STATUS Status;
//  UINT32 Attributes = 0;
//  UINTN DataSize = 0;
//  VOID* Data = NULL;
//
//
//  Status = gRT->GetVariable(L"PK", &EFI_GLOBAL_VARIABLE, &Attributes, &DataSize, NULL);
//  if (Status == EFI_BUFFER_TOO_SMALL) {
//    DataBuffer = AllocatePool(DataSize);
//      if (DataBuffer == NULL) {
//        return EFI_OUT_OF_RESOURCES;
//      }
//
//  }
//  Status = gRT->GetVariable(L"PK", &EFI_GLOBAL_VARIABLE, &Attributes, &DataSize, DataBuffer);
//
//  EFI_SIGNATURE_LIST *SigList = (EFI_SIGNATURE_LIST*)DataBuffer; //parsing the efi_signature_list into the pointer Siglist
//  UINTN               Remaining = DataSize; 
//
//  //checking if the remaining data buffer has enough room for
//  while (Remaining >= sizeof(EFI_SIGNATURE_LIST)) {
//
//    // Basic sanity: list header must fit inside remaining buffer
//    if (SigList->SignatureListSize < sizeof(EFI_SIGNATURE_LIST) ||
//      SigList->SignatureListSize > Remaining) {
//      break;
//    }
//
//    if (SigList->SignatureSize >= 0) {
//      UINTN HeaderSize = sizeof(EFI_SIGNATURE_LIST) + SigList->SignatureHeaderSize;
//      UINTN PayloadBytes = SigList->SignatureListSize - HEADER;
//
//      *EntryCount += PayloadBytes / SigList->SignatureSize;
//    }
//
//    Remaining -= SigList->SignatureListSize;
//    SigList = (EFI_SIGNATURE_LIST*)((UINT8*)SigList + SigList->SignatureListSize);
//  }
//
//  FreePool(DataBuffer);
//  return EFI_SUCCESS;
//}

//check cert time
//OUT EFI_TIME time;
//Status = gRT->GetTime(&time, NULL);

//dbenum() {
//  //parse the signarure list
//
//}
//
//dbxenum() {
//  //parse with signature list 
//}
//
//
//SecureBootenum() {
//  //This will take lomger
//}
//
//BootOrderenum() {
//
//}

//redo this pat later

//EFI_STATUS
//EFIAPI
//UefiMain(IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE* SystemTable)
//{
//  UINTN Count = sizeof(VarsToTest) / sizeof(TEST_VAR);
//
//  for (UINTN i = 0; i < Count; i++) {
//
//    UINT32 Attributes = 0;
//    UINTN DataSize = 0;
//    VOID* Buffer = NULL;
//
//    EFI_STATUS Status = gRT->GetVariable(VarsToTest[i].Name, &VarsToTest[i].Guid, &Attributes, &DataSize, NULL);
//
//    if (Status == EFI_BUFFER_TOO_SMALL) {
//
//      Buffer = AllocatePool(DataSize);
//      if (!Buffer) {
//        Print(L"Allocation failed for %s\n", VarsToTest[i].Name);
//        continue;
//      }
//
//      Status = gRT->GetVariable(VarsToTest[i].Name, &VarsToTest[i].Guid, &Attributes, &DataSize, Buffer);
//
//      if (!EFI_ERROR(Status)) {
//        Print(L"%s retrieved (%u bytes)\n", VarsToTest[i].Name, DataSize);
//      }
//
//      FreePool(Buffer);
//    }
//    else if (Status == EFI_NOT_FOUND) {
//      Print(L"%s not found\n", VarsToTest[i].Name);
//    }
//    else if (!EFI_ERROR(Status)) {
//      Print(L"%s exists (zero-length variable)\n", VarsToTest[i].Name);
//    }
//
//    if (!EFI_ERROR(Status)) {
//      if ((Attributes & EFI_VARIABLE_NON_VOLATILE) &&
//        (Attributes & EFI_VARIABLE_RUNTIME_ACCESS))
//      {
//        Print(L"%s is persistent\n", VarsToTest[i].Name);
//      }
//    }
//  }
//
//  return EFI_SUCCESS;
//}


