package mms

import (
	"errors"
	"fmt"

	"github.com/weiwentao996/go-iec61850/ber"
)

// ObjectClass values for MMS GetNameList.
const (
	ObjectClassNamedVariable     = 0
	ObjectClassNamedVariableList = 2
	ObjectClassDomain            = 9
)

// ObjectName identifies an MMS VMD-specific, Domain-specific, or AA-specific object.
type ObjectName struct {
	Scope    string // "vmd", "domain", "aa"
	DomainID string
	ItemID   string
}

func DomainObject(domainID, itemID string) ObjectName {
	return ObjectName{Scope: "domain", DomainID: domainID, ItemID: itemID}
}

func VMDObject(itemID string) ObjectName {
	return ObjectName{Scope: "vmd", ItemID: itemID}
}

// TypeSpec is a simplified MMS variable type specification returned by GetVariableAccessAttributes.
type TypeSpec struct {
	Name     string
	Type     string // struct, array, bool, bitstring, int, uint, float, octetstring, string, utctime, binarytime
	Elements []TypeSpec
}

// InformationReport represents an unconfirmed MMS InformationReport PDU.
type InformationReport struct {
	VariableListName *ObjectName
	Variables        []ObjectName
	Values           []Value
}

// ---------------- Encoding ----------------

// EncodeInitiateRequest builds a standard IEC 61850 MMS Initiate-RequestPDU (0xA8).
func EncodeInitiateRequest(maxPDUSize uint32) []byte {
	if maxPDUSize == 0 {
		maxPDUSize = 65000
	}
	// servicesSupportedCalling matching libiec61850 (85 bits).
	servicesSupported := []byte{0xEE, 0x1C, 0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x79, 0xEF, 0x18}
	// parameterCBB: 11 bits -> 0xF1 0x00 with 5 unused bits.
	paramCBB := []byte{0x05, 0xF1, 0x00}

	detail := ber.EncodeContext(4,
		ber.EncodeContextPrimitive(0, []byte{0x01}), // proposedVersionNumber = 1
		ber.EncodeContextPrimitive(1, paramCBB),
		ber.EncodeContextPrimitive(2, ber.EncodeBitStringBytes(servicesSupported, 85)),
	)

	var body []byte
	body = append(body, ber.EncodeContextPrimitive(0, ber.EncodeUintBytes(uint64(maxPDUSize)))...)
	body = append(body, ber.EncodeContextPrimitive(1, ber.EncodeUintBytes(10))...) // maxServOutstandingCalling
	body = append(body, ber.EncodeContextPrimitive(2, ber.EncodeUintBytes(10))...) // maxServOutstandingCalled
	body = append(body, ber.EncodeContextPrimitive(3, ber.EncodeUintBytes(10))...) // dataStructureNestingLevel
	body = append(body, detail...)

	return ber.EncodeTLV(ber.ClassContext, true, 8, body)
}

// DecodeInitiateResponse validates an MMS Initiate-ResponsePDU (0xA9).
func DecodeInitiateResponse(pdu []byte) (maxPDUSize uint32, err error) {
	el, _, err := ber.DecodeOne(pdu)
	if err != nil {
		return 0, fmt.Errorf("mms: decode initiate response: %w", err)
	}
	if el.Class == ber.ClassContext && el.Tag == 10 {
		return 0, errors.New("mms: server returned initiate-ErrorPDU")
	}
	if el.Class != ber.ClassContext || el.Tag != 9 {
		return 0, fmt.Errorf("mms: expected initiate-ResponsePDU [9], got 0x%02x", el.RawTag)
	}
	kids, err := el.ParseChildren()
	if err != nil {
		return 0, err
	}
	maxPDUSize = 65000
	for _, k := range kids {
		if k.Class == ber.ClassContext && k.Tag == 0 {
			if v := ber.DecodeUint(k.Value); v > 0 {
				maxPDUSize = uint32(v)
			}
		}
	}
	return maxPDUSize, nil
}

// EncodeConcludeRequest encodes an MMS Conclude-RequestPDU (0x8B 0x00).
func EncodeConcludeRequest() []byte {
	return ber.EncodeContextPrimitive(11, nil)
}

func encodeConfirmedRequest(invokeID uint32, serviceTag uint32, serviceBody []byte) []byte {
	inv := ber.EncodeRawTLV(0x02, ber.EncodeUintBytes(uint64(invokeID)))
	svc := ber.EncodeTLV(ber.ClassContext, true, serviceTag, serviceBody)
	return ber.EncodeTLV(ber.ClassContext, true, 0, append(inv, svc...))
}

func encodeObjectName(name ObjectName) []byte {
	switch name.Scope {
	case "vmd":
		return ber.EncodeContextPrimitive(0, []byte(name.ItemID))
	case "aa":
		return ber.EncodeContextPrimitive(2, []byte(name.ItemID))
	default: // domain-specific [1] SEQUENCE { domainId, itemId }
		inner := append(
			ber.EncodeRawTLV(0x1A, []byte(name.DomainID)),
			ber.EncodeRawTLV(0x1A, []byte(name.ItemID))...,
		)
		return ber.EncodeContext(1, inner)
	}
}

func decodeObjectName(el ber.Element) (ObjectName, error) {
	if el.Class != ber.ClassContext {
		return ObjectName{}, fmt.Errorf("mms: unexpected ObjectName tag 0x%02x", el.RawTag)
	}
	switch el.Tag {
	case 0:
		return ObjectName{Scope: "vmd", ItemID: string(el.Value)}, nil
	case 1:
		kids, err := el.ParseChildren()
		if err != nil || len(kids) < 2 {
			return ObjectName{}, errors.New("mms: invalid domain-specific ObjectName")
		}
		return ObjectName{Scope: "domain", DomainID: string(kids[0].Value), ItemID: string(kids[1].Value)}, nil
	case 2:
		return ObjectName{Scope: "aa", ItemID: string(el.Value)}, nil
	default:
		return ObjectName{}, fmt.Errorf("mms: unknown ObjectName scope tag %d", el.Tag)
	}
}

// EncodeGetNameListRequest encodes ConfirmedRequest [1] getNameList.
func EncodeGetNameListRequest(invokeID uint32, objectClass int, domainScope string, continueAfter string) []byte {
	// [0] objectClass -> [0] basicObjectClass INTEGER
	objClass := ber.EncodeContext(0, ber.EncodeContextPrimitive(0, ber.EncodeIntBytes(int64(objectClass))))
	// [1] objectScope -> [0] vmdSpecific NULL or [1] domainSpecific VisibleString
	var scope []byte
	if domainScope == "" {
		scope = ber.EncodeContext(1, ber.EncodeContextPrimitive(0, nil))
	} else {
		scope = ber.EncodeContext(1, ber.EncodeContextPrimitive(1, []byte(domainScope)))
	}
	body := append(objClass, scope...)
	if continueAfter != "" {
		body = append(body, ber.EncodeContextPrimitive(2, []byte(continueAfter))...)
	}
	return encodeConfirmedRequest(invokeID, 1, body)
}

// DecodeGetNameListResponse decodes ConfirmedResponse [1] getNameList.
func DecodeGetNameListResponse(svc ber.Element) (names []string, moreFollows bool, err error) {
	kids, err := svc.ParseChildren()
	if err != nil {
		return nil, false, err
	}
	// ISO 9506-2: moreFollows BOOLEAN DEFAULT TRUE.
	moreFollows = true
	for _, k := range kids {
		if k.Class != ber.ClassContext {
			continue
		}
		switch k.Tag {
		case 0: // listOfIdentifier
			idEls, err := k.ParseChildren()
			if err != nil {
				return nil, false, err
			}
			names = make([]string, 0, len(idEls))
			for _, idEl := range idEls {
				names = append(names, string(idEl.Value))
			}
		case 1: // moreFollows
			moreFollows = ber.DecodeBool(k.Value)
		}
	}
	return names, moreFollows, nil
}

// EncodeReadVariablesRequest encodes ConfirmedRequest [4] read for a list of variables.
func EncodeReadVariablesRequest(invokeID uint32, names []ObjectName) []byte {
	var listContent []byte
	for _, n := range names {
		// VariableSpecification ::= CHOICE { [0] name ObjectName }
		varSpec := ber.EncodeContext(0, encodeObjectName(n))
		listContent = append(listContent, ber.EncodeSequence(varSpec)...)
	}
	// [1] variableAccessSpecification -> [0] listOfVariable
	vas := ber.EncodeContext(1, ber.EncodeContext(0, listContent))
	return encodeConfirmedRequest(invokeID, 4, vas)
}

// EncodeReadVariableListRequest encodes ConfirmedRequest [4] read for a NamedVariableList (DataSet).
func EncodeReadVariableListRequest(invokeID uint32, listName ObjectName) []byte {
	// [1] variableAccessSpecification -> [1] variableListName ObjectName
	vas := ber.EncodeContext(1, ber.EncodeContext(1, encodeObjectName(listName)))
	return encodeConfirmedRequest(invokeID, 4, vas)
}

// DecodeReadResponse decodes ConfirmedResponse [4] read into a slice of Values.
func DecodeReadResponse(svc ber.Element) ([]Value, error) {
	kids, err := svc.ParseChildren()
	if err != nil {
		return nil, err
	}
	for _, k := range kids {
		if k.Class == ber.ClassContext && k.Tag == 1 { // [1] listOfAccessResult
			resEls, err := k.ParseChildren()
			if err != nil {
				return nil, err
			}
			out := make([]Value, 0, len(resEls))
			for _, rEl := range resEls {
				v, err := DecodeAccessResult(rEl)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			return out, nil
		}
	}
	return nil, errors.New("mms: read response missing listOfAccessResult")
}

// EncodeWriteVariablesRequest encodes ConfirmedRequest [5] write for one or more variables.
func EncodeWriteVariablesRequest(invokeID uint32, names []ObjectName, values []Value) ([]byte, error) {
	if len(names) != len(values) || len(names) == 0 {
		return nil, errors.New("mms: write names/values length mismatch")
	}
	var listContent []byte
	for _, n := range names {
		varSpec := ber.EncodeContext(0, encodeObjectName(n))
		listContent = append(listContent, ber.EncodeSequence(varSpec)...)
	}
	vas := ber.EncodeContext(0, listContent)

	var dataContent []byte
	for _, v := range values {
		dv, err := EncodeData(v)
		if err != nil {
			return nil, err
		}
		dataContent = append(dataContent, dv...)
	}
	listOfData := ber.EncodeContext(0, dataContent)
	// Per ISO 9506-2 Write-Request:
	//   variableAccessSpecification VariableAccessSpecification (CHOICE [0] listOfVariable | [1] variableListName)
	//   listOfData [0] IMPLICIT SEQUENCE OF Data
	// Note: variableAccessSpecification is untagged CHOICE, so [0] listOfVariable directly followed by [0] listOfData!
	body := append(vas, listOfData...)
	return encodeConfirmedRequest(invokeID, 5, body), nil
}

// DecodeWriteResponse decodes ConfirmedResponse [5] write into per-item DataAccessError codes (0 = success).
func DecodeWriteResponse(svc ber.Element) ([]int, error) {
	kids, err := svc.ParseChildren()
	if err != nil {
		return nil, err
	}
	out := make([]int, 0, len(kids))
	for _, k := range kids {
		if k.Class == ber.ClassContext && k.Tag == 1 { // [1] success NULL
			out = append(out, 0)
		} else if k.Class == ber.ClassContext && k.Tag == 0 { // [0] failure DataAccessError
			code := int(ber.DecodeInt(k.Value))
			if code == 0 {
				code = -1
			}
			out = append(out, code)
		}
	}
	return out, nil
}

// EncodeGetVariableAccessAttributesRequest encodes ConfirmedRequest [6].
func EncodeGetVariableAccessAttributesRequest(invokeID uint32, name ObjectName) []byte {
	body := ber.EncodeContext(0, encodeObjectName(name))
	return encodeConfirmedRequest(invokeID, 6, body)
}

// DecodeGetVariableAccessAttributesResponse decodes ConfirmedResponse [6].
func DecodeGetVariableAccessAttributesResponse(svc ber.Element) (*TypeSpec, error) {
	kids, err := svc.ParseChildren()
	if err != nil {
		return nil, err
	}
	for _, k := range kids {
		if k.Class == ber.ClassContext && k.Tag == 2 { // [2] typeSpecification
			sub, err := k.ParseChildren()
			if err != nil || len(sub) == 0 {
				return nil, errors.New("mms: empty typeSpecification")
			}
			ts := decodeTypeSpec("", sub[0])
			return &ts, nil
		}
	}
	return nil, errors.New("mms: GetVariableAccessAttributes missing typeSpecification")
}

func decodeTypeSpec(name string, el ber.Element) TypeSpec {
	ts := TypeSpec{Name: name}
	if el.Class != ber.ClassContext {
		return ts
	}
	switch el.Tag {
	case 1:
		ts.Type = TypeArray
	case 2: // structure: [1] components SEQUENCE OF SEQUENCE { [0] componentName, [1] componentType }
		ts.Type = TypeStruct
		kids, err := el.ParseChildren()
		if err == nil {
			for _, k := range kids {
				if k.Class == ber.ClassContext && k.Tag == 1 {
					comps, _ := k.ParseChildren()
					for _, comp := range comps {
						fields, _ := comp.ParseChildren()
						cName := ""
						var cTypeEl *ber.Element
						for i := range fields {
							if fields[i].Class == ber.ClassContext && fields[i].Tag == 0 {
								cName = string(fields[i].Value)
							} else if fields[i].Class == ber.ClassContext && fields[i].Tag == 1 {
								sub, _ := fields[i].ParseChildren()
								if len(sub) > 0 {
									cTypeEl = &sub[0]
								}
							}
						}
						if cTypeEl != nil {
							ts.Elements = append(ts.Elements, decodeTypeSpec(cName, *cTypeEl))
						} else if cName != "" {
							ts.Elements = append(ts.Elements, TypeSpec{Name: cName})
						}
					}
				}
			}
		}
	case 3:
		ts.Type = TypeBool
	case 4:
		ts.Type = TypeBitString
	case 5:
		ts.Type = TypeInt
	case 6:
		ts.Type = TypeUint
	case 7:
		ts.Type = TypeFloat
	case 9:
		ts.Type = TypeOctetString
	case 10, 11, 16:
		ts.Type = TypeString
	case 12:
		ts.Type = TypeBinaryTime
	case 17:
		ts.Type = TypeUtcTime
	}
	return ts
}

// EncodeGetNamedVariableListAttributesRequest encodes ConfirmedRequest [12].
func EncodeGetNamedVariableListAttributesRequest(invokeID uint32, listName ObjectName) []byte {
	return encodeConfirmedRequest(invokeID, 12, encodeObjectName(listName))
}

// DecodeGetNamedVariableListAttributesResponse decodes ConfirmedResponse [12].
func DecodeGetNamedVariableListAttributesResponse(svc ber.Element) (members []ObjectName, deletable bool, err error) {
	kids, err := svc.ParseChildren()
	if err != nil {
		return nil, false, err
	}
	for _, k := range kids {
		if k.Class != ber.ClassContext {
			continue
		}
		switch k.Tag {
		case 0: // mmsDeletable
			deletable = ber.DecodeBool(k.Value)
		case 1: // listOfVariable
			varEls, err := k.ParseChildren()
			if err != nil {
				return nil, false, err
			}
			for _, ve := range varEls {
				vFields, err := ve.ParseChildren()
				if err != nil || len(vFields) == 0 {
					continue
				}
				// vFields[0] is [0] name -> ObjectName
				if vFields[0].Class == ber.ClassContext && vFields[0].Tag == 0 {
					nameSubs, err := vFields[0].ParseChildren()
					if err == nil && len(nameSubs) > 0 {
						if on, err := decodeObjectName(nameSubs[0]); err == nil {
							members = append(members, on)
						}
					}
				}
			}
		}
	}
	return members, deletable, nil
}

// DecodeInformationReport decodes Unconfirmed-PDU [3] -> [0] informationReport.
func DecodeInformationReport(unconfEl ber.Element) (*InformationReport, error) {
	kids, err := unconfEl.ParseChildren()
	if err != nil || len(kids) == 0 {
		return nil, errors.New("mms: empty unconfirmed PDU")
	}
	irEl := kids[0]
	if irEl.Class != ber.ClassContext || irEl.Tag != 0 {
		return nil, fmt.Errorf("mms: expected informationReport [0], got tag %d", irEl.Tag)
	}
	fields, err := irEl.ParseChildren()
	if err != nil {
		return nil, err
	}

	ir := &InformationReport{}
	// First element is VariableAccessSpecification (CHOICE [0] listOfVariable | [1] variableListName).
	// Second element is [0] IMPLICIT listOfAccessResult.
	// Note both listOfVariable and listOfAccessResult have tag [0], so we distinguish by position!
	if len(fields) >= 1 {
		vas := fields[0]
		if vas.Class == ber.ClassContext && vas.Tag == 1 {
			nameSubs, err := vas.ParseChildren()
			if err == nil && len(nameSubs) > 0 {
				if on, err := decodeObjectName(nameSubs[0]); err == nil {
					ir.VariableListName = &on
				}
			}
		} else if vas.Class == ber.ClassContext && vas.Tag == 0 {
			varEls, _ := vas.ParseChildren()
			for _, ve := range varEls {
				vFields, _ := ve.ParseChildren()
				if len(vFields) > 0 && vFields[0].Class == ber.ClassContext && vFields[0].Tag == 0 {
					nameSubs, _ := vFields[0].ParseChildren()
					if len(nameSubs) > 0 {
						if on, err := decodeObjectName(nameSubs[0]); err == nil {
							ir.Variables = append(ir.Variables, on)
						}
					}
				}
			}
		}
	}
	if len(fields) >= 2 {
		resEls, err := fields[1].ParseChildren()
		if err != nil {
			return nil, err
		}
		for _, rEl := range resEls {
			v, err := DecodeAccessResult(rEl)
			if err != nil {
				return nil, err
			}
			ir.Values = append(ir.Values, v)
		}
	}
	return ir, nil
}
