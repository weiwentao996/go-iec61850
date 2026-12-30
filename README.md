# go-iec61850

Pure-Go IEC 61850 MMS Client library (`CGO_ENABLED=0`, zero external dependencies, Go 1.18+).

## Architecture

- `ber/`: ASN.1 BER TLV encoder & decoder (supports definite & indefinite length, OID, MMS IEEE-754 float, UtcTime, BinaryTime, BitString)
- `iso/`: RFC 1006 TPKT → ISO 8073 COTP (with multi-fragment EOT reassembly) → ISO 8327 Session → ISO 8823 Presentation → ISO 8650-1 ACSE
- `mms/`: ISO 9506 MMS client (Initiate, Conclude, GetNameList with `moreFollows`, GetVariableAccessAttributes, GetNamedVariableListAttributes, Read, Write, InformationReport demultiplexing)
- Root package `iec61850`: High-level IEC 61850 MMS Client (Connect, Browse/Directory, Read/Write, DataSets, URCB/BRCB Report subscriptions with multi-segment reassembly & index fallback, SGCB Setting Group transactions, Control Direct/SBOw)
