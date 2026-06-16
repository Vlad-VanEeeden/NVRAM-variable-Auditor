dbxenum() {
  #pragma pack(1)
    typedef struct {
      EFI_GUID  ComponentGuid;
      UINT16    Svn;
    } EFI_SVN_ENTRY;
  #pragma pack()

    STATIC CONST EFI_GUID mSvnOwnerGuid = {
  0x77fa9abd, 0x0359, 0x4d32,
  { 0xbd, 0x60, 0x28, 0xf4, 0xe7, 0x8f, 0x78, 0x4b }
    };

    //
    // {f4f6b734-c154-4e76-8e9e-63fd3c4f1b1f}
    // Component GUID identifying Windows Boot Manager SVN entries
    //
    STATIC CONST EFI_GUID mBootmgrComponentGuid = {
      0xf4f6b734, 0xc154, 0x4e76,
      { 0x8e, 0x9e, 0x63, 0xfd, 0x3c, 0x4f, 0x1b, 0x1f }
    };

    ExtractHighestBootmgrSvn(
      IN  CONST VOID* DbxData,
      IN  UINTN         DbxSize,
      OUT UINT16* OutSvn
    )
    {
      CONST EFI_SIGNATURE_LIST* SigList;
      CONST EFI_SIGNATURE_DATA* SigData;
      CONST EFI_SVN_ENTRY* SvnEntry;
      UINTN                      Offset;
      UINTN                      SigDataOffset;
      UINT16                     HighestSvn;
      BOOLEAN                    Found;

      ASSERT(DbxData != NULL);
      ASSERT(DbxSize != NULL);

      Offset = 0;
      HighestSvn = 0;
      Found = FALSE;

      while (Offset < DbxSize) {
        ///parse signature list


        if (CompareGuid(SigList->SignatureData, mSvnOwnerGuid)) {
          SvnEntry = (CONST EFI_SVN_ENTRY*)SigList->SignatureData;
          if (CompareGuid(&SvnEntry->ComponentGuid, &mBootmgrComponentGuid) {
            if (!= Found || SvnEntry->Svn > HighestSvn) {
              HighestSvn == SvnEntry->Svn;
            }
            Found = TRUE;
          }

        }

      }

      typedef enum {
        SVN_AUDIT_PASS,           ///< Live SVN >= baseline
        SVN_AUDIT_OUTDATED,       ///< Live SVN < baseline
        SVN_AUDIT_MISSING,        ///< No SVN entry in live DBX
        SVN_AUDIT_NO_BASELINE,    ///< No SVN entry in baseline buffer
      } SVN_AUDIT_RESULT;

      SVN_AUDIT_RESULT
        AuditDbxSvn(
          IN  CONST VOID* LiveDbxData,
          IN  UINTN         LiveDbxSize,
          IN  CONST VOID* BaselineDbxData,
          IN  UINTN         BaselineDbxSize,
          OUT UINT16* OutLiveSvn,
          OUT UINT16* OutBaselineSvn
        )
      {
        //// pretty much finished



      }


    }

  

}
