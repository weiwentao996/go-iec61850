package iec61850

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/weiwentao996/go-iec61850/mms"
)

// GetRCBValues reads the live attributes of a Report Control Block instance.
func (c *Client) GetRCBValues(rcbRef string) (*RCBInfo, error) {
	if !c.IsConnected() {
		return nil, errors.New("iec61850: not connected")
	}
	isBuffered := isBufferedRCBRef(rcbRef)
	fc := "RP"
	if isBuffered {
		fc = "BR"
	}
	objName, err := toMMSObjectName(rcbRef, fc)
	if err != nil {
		return nil, err
	}

	// Read both the live structure values and the variable type specification so we map
	// optional attributes (Resv, ResvTms, EntryID, Owner, etc.) accurately by field name.
	spec, specErr := c.mmsClient.GetVariableAccessAttributes(objName)
	vals, err := c.mmsClient.ReadVariables([]mms.ObjectName{objName})
	if err != nil {
		return nil, fmt.Errorf("GetRCBValues(%s): %w", rcbRef, err)
	}
	if len(vals) == 0 || vals[0].Type == mms.TypeError {
		code := 0
		if len(vals) > 0 {
			code = vals[0].ErrCode
		}
		return nil, fmt.Errorf("GetRCBValues(%s): DataAccessError(%d)", rcbRef, code)
	}

	info := &RCBInfo{
		Ref:        rcbRef,
		IsBuffered: isBuffered,
	}
	structVal := vals[0]
	if structVal.Type != mms.TypeStruct {
		return info, nil
	}

	if specErr == nil && spec != nil && len(spec.Elements) == len(structVal.Elements) {
		for i, fieldSpec := range spec.Elements {
			applyRCBField(info, fieldSpec.Name, structVal.Elements[i])
		}
	} else {
		// Standard IEC 61850-8-1 positional fallback if GetVariableAccessAttributes is unsupported.
		names := standardRCBFieldOrder(isBuffered)
		for i := 0; i < len(structVal.Elements) && i < len(names); i++ {
			applyRCBField(info, names[i], structVal.Elements[i])
		}
	}
	return info, nil
}

// EnableRCB configures an RCB instance, registers the report callback, sets RptEna=true,
// and optionally triggers a General Interrogation (GI).
func (c *Client) EnableRCB(rcbRef string, opts RCBEnableOptions, cb ReportCallback) (*RCBInfo, error) {
	if !c.IsConnected() {
		return nil, errors.New("iec61850: not connected")
	}

	curInfo, err := c.GetRCBValues(rcbRef)
	if err != nil {
		return nil, fmt.Errorf("EnableRCB read current(%s): %w", rcbRef, err)
	}

	isBuffered := opts.Buffered || curInfo.IsBuffered
	fc := "RP"
	if isBuffered {
		fc = "BR"
	}
	baseObj, err := toMMSObjectName(rcbRef, fc)
	if err != nil {
		return nil, err
	}

	effectiveRptID := opts.RptID
	if effectiveRptID == "" {
		effectiveRptID = curInfo.RptID
	}

	// Register callback BEFORE enabling RptEna so no initial/GI report is lost.
	if cb != nil {
		c.mu.Lock()
		c.reportSubs[rcbRef] = &reportSub{
			rcbRef: rcbRef,
			rptID:  effectiveRptID,
			cb:     cb,
		}
		c.mu.Unlock()
	}

	writeField := func(field string, v mms.Value) error {
		target := mms.DomainObject(baseObj.DomainID, baseObj.ItemID+"$"+field)
		codes, wErr := c.mmsClient.WriteVariables([]mms.ObjectName{target}, []mms.Value{v})
		if wErr != nil {
			return wErr
		}
		if len(codes) > 0 && codes[0] != 0 {
			return fmt.Errorf("DataAccessError(%d)", codes[0])
		}
		return nil
	}

	// Best-effort configuration of optional dynamic RCB attributes (devices may mark some read-only).
	if opts.DataSetRef != "" {
		dsMMS := strings.ReplaceAll(opts.DataSetRef, ".", "$")
		_ = writeField("DatSet", mms.NewVisibleString(dsMMS))
	}
	if opts.RptID != "" {
		_ = writeField("RptID", mms.NewVisibleString(opts.RptID))
	}
	if opts.OptFlds != 0 {
		_ = writeField("OptFlds", encodeOptFldsBitString(opts.OptFlds))
	} else if opts.ForceDataRef && curInfo.OptFlds&RptOptDataRef == 0 {
		_ = writeField("OptFlds", encodeOptFldsBitString(curInfo.OptFlds|RptOptDataRef))
	}
	if opts.TrgOps != 0 {
		_ = writeField("TrgOps", encodeTrgOpsBitString(opts.TrgOps))
	}
	if opts.IntgPd > 0 {
		_ = writeField("IntgPd", mms.NewUint(uint64(opts.IntgPd)))
	}
	if opts.BufTm > 0 {
		_ = writeField("BufTm", mms.NewUint(uint64(opts.BufTm)))
	}
	if isBuffered && opts.PurgeBuf {
		_ = writeField("PurgeBuf", mms.NewBool(true))
	}
	if isBuffered && len(opts.EntryID) > 0 {
		_ = writeField("EntryID", mms.NewOctetString(opts.EntryID))
	}

	// Enable reporting (mandatory).
	if err := writeField("RptEna", mms.NewBool(true)); err != nil {
		return nil, fmt.Errorf("EnableRCB(%s) write RptEna=true failed: %w", rcbRef, err)
	}

	if opts.TriggerGI {
		_ = writeField("GI", mms.NewBool(true))
	}

	updated, err := c.GetRCBValues(rcbRef)
	if err != nil {
		curInfo.RptEna = true
		return curInfo, nil
	}
	return updated, nil
}

// DisableRCB sets RptEna=false and removes the local report callback.
func (c *Client) DisableRCB(rcbRef string) error {
	c.mu.Lock()
	delete(c.reportSubs, rcbRef)
	c.mu.Unlock()

	if !c.IsConnected() {
		return nil
	}
	fc := "RP"
	if isBufferedRCBRef(rcbRef) {
		fc = "BR"
	}
	baseObj, err := toMMSObjectName(rcbRef, fc)
	if err != nil {
		return err
	}
	target := mms.DomainObject(baseObj.DomainID, baseObj.ItemID+"$RptEna")
	_, err = c.mmsClient.WriteVariables([]mms.ObjectName{target}, []mms.Value{mms.NewBool(false)})
	return err
}

// TriggerGI writes GI=true on an already enabled RCB instance.
func (c *Client) TriggerGI(rcbRef string) error {
	if !c.IsConnected() {
		return errors.New("iec61850: not connected")
	}
	fc := "RP"
	if isBufferedRCBRef(rcbRef) {
		fc = "BR"
	}
	baseObj, err := toMMSObjectName(rcbRef, fc)
	if err != nil {
		return err
	}
	target := mms.DomainObject(baseObj.DomainID, baseObj.ItemID+"$GI")
	codes, err := c.mmsClient.WriteVariables([]mms.ObjectName{target}, []mms.Value{mms.NewBool(true)})
	if err != nil {
		return fmt.Errorf("TriggerGI(%s): %w", rcbRef, err)
	}
	if len(codes) > 0 && codes[0] != 0 {
		return fmt.Errorf("TriggerGI(%s): DataAccessError(%d)", rcbRef, codes[0])
	}
	return nil
}

// ---------------- Incoming InformationReport Decoder ----------------

func (c *Client) handleInfoReport(ir *mms.InformationReport) {
	if ir == nil || len(ir.Values) == 0 {
		return
	}

	// Check if this is a LastApplError notification (Control failure details).
	if len(ir.Variables) > 0 && strings.EqualFold(ir.Variables[0].ItemID, "LastApplError") {
		c.handleLastApplError(ir.Values[0])
		return
	}

	// Standard IEC 61850 Report has VariableListName.ItemID == "RPT" or Variables[0].ItemID == "RPT".
	isRpt := false
	if ir.VariableListName != nil && ir.VariableListName.ItemID == "RPT" {
		isRpt = true
	} else if len(ir.Variables) > 0 && ir.Variables[0].ItemID == "RPT" {
		isRpt = true
	}
	if !isRpt || len(ir.Values) < 3 {
		return
	}

	idx := 0
	rptID := ir.Values[idx].StrVal
	idx++

	optFlds := ir.Values[idx]
	idx++

	ev := ReportEvent{RptID: rptID}

	// OptFlds bit positions per IEC 61850-8-1 (matching libiec61850 client_report.c):
	// bit 1: SeqNum
	// bit 2: TimeStamp (TimeOfEntry)
	// bit 3: ReasonForInclusion
	// bit 4: DataSetName
	// bit 5: DataReference
	// bit 6: BufOvfl
	// bit 7: EntryID
	// bit 8: ConfRev
	// bit 9: Segmentation
	hasSeqNum := optFlds.GetBit(1)
	hasTimeStamp := optFlds.GetBit(2)
	hasReason := optFlds.GetBit(3)
	hasDataSet := optFlds.GetBit(4)
	hasDataRef := optFlds.GetBit(5)
	hasBufOvfl := optFlds.GetBit(6)
	hasEntryID := optFlds.GetBit(7)
	hasConfRev := optFlds.GetBit(8)
	hasSegmentation := optFlds.GetBit(9)

	if hasSeqNum && idx < len(ir.Values) {
		ev.HasSeqNum = true
		ev.SeqNum = uint16(asUint64(ir.Values[idx]))
		idx++
	}
	if hasTimeStamp && idx < len(ir.Values) {
		ev.HasTimestamp = true
		ev.TimestampMs = ir.Values[idx].TimeMs
		idx++
	}
	if hasDataSet && idx < len(ir.Values) {
		ev.DataSetRef = ir.Values[idx].StrVal
		idx++
	}
	if hasBufOvfl && idx < len(ir.Values) {
		ev.HasBufOvfl = true
		ev.BufOvfl = ir.Values[idx].BoolVal
		idx++
	}
	if hasEntryID && idx < len(ir.Values) {
		ev.EntryID = ir.Values[idx].BytesVal
		idx++
	}
	if hasConfRev && idx < len(ir.Values) {
		ev.HasConfRev = true
		ev.ConfRev = uint32(asUint64(ir.Values[idx]))
		idx++
	}

	moreSegments := false
	if hasSegmentation && idx+1 < len(ir.Values) {
		// subSeqNum = ir.Values[idx]
		idx++
		moreSegments = ir.Values[idx].BoolVal
		idx++
	}

	if idx >= len(ir.Values) {
		return
	}
	inclusion := ir.Values[idx]
	idx++

	var includedIndices []int
	for bitIdx := 0; bitIdx < inclusion.BitLen; bitIdx++ {
		if inclusion.GetBit(bitIdx) {
			includedIndices = append(includedIndices, bitIdx)
		}
	}

	dataRefs := make([]string, len(includedIndices))
	if hasDataRef {
		for i := range includedIndices {
			if idx >= len(ir.Values) {
				break
			}
			dataRefs[i] = ir.Values[idx].StrVal
			idx++
		}
	}

	dataVals := make([]mms.Value, len(includedIndices))
	for i := range includedIndices {
		if idx >= len(ir.Values) {
			break
		}
		dataVals[i] = ir.Values[idx]
		idx++
	}

	reasons := make([]int, len(includedIndices))
	if hasReason {
		for i := range includedIndices {
			if idx >= len(ir.Values) {
				break
			}
			reasons[i] = decodeReasonBitString(ir.Values[idx])
			idx++
		}
	} else {
		for i := range reasons {
			reasons[i] = ReasonUnknown
		}
	}

	for i, memberIdx := range includedIndices {
		normRef, normFC := NormalizeMMSRef(dataRefs[i])
		ev.Items = append(ev.Items, ReportItem{
			Index:       memberIdx,
			DataRef:     normRef,
			FC:          normFC,
			Reason:      reasons[i],
			ReasonNames: DecodeReasons(reasons[i]),
			Value:       fromMMSValue(dataVals[i]),
		})
	}

	// Handle multi-segment report reassembly if server split a large DataSet across segments.
	c.mu.Lock()
	if moreSegments {
		acc, exists := c.segBuffers[rptID]
		if !exists {
			cp := ev
			c.segBuffers[rptID] = &cp
		} else {
			acc.Items = append(acc.Items, ev.Items...)
		}
		c.mu.Unlock()
		return
	}
	if acc, exists := c.segBuffers[rptID]; exists {
		acc.Items = append(acc.Items, ev.Items...)
		ev = *acc
		delete(c.segBuffers, rptID)
	}

	// Match registered subscription by rptID (or rcbRef suffix).
	var matched []*reportSub
	for _, sub := range c.reportSubs {
		if sub.rptID == rptID || sub.rcbRef == rptID || strings.HasSuffix(sub.rcbRef, "."+rptID) {
			matched = append(matched, sub)
		}
	}
	c.mu.Unlock()

	for _, sub := range matched {
		evCopy := ev
		evCopy.RCBRef = sub.rcbRef
		cb := sub.cb
		select {
		case c.reportQueue <- func() { cb(evCopy) }:
		default:
		}
	}
}

func (c *Client) handleLastApplError(v mms.Value) {
	if v.Type != mms.TypeStruct || len(v.Elements) < 5 {
		return
	}
	info := &applErrorInfo{
		ctlObj:   v.Elements[0].StrVal,
		errorVal: int(v.Elements[1].IntVal),
		addCause: int(v.Elements[4].IntVal),
		at:       time.Now(),
	}
	c.mu.Lock()
	c.lastApplError = info
	c.mu.Unlock()
}

// ---------------- RCB Helpers ----------------

func isBufferedRCBRef(rcbRef string) bool {
	return strings.Contains(rcbRef, ".BR.") || strings.Contains(rcbRef, "$BR$")
}

func standardRCBFieldOrder(buffered bool) []string {
	if buffered {
		return []string{"RptID", "RptEna", "DatSet", "ConfRev", "OptFlds", "BufTm", "SqNum", "TrgOps", "IntgPd", "GI", "PurgeBuf", "EntryID", "TimeofEntry", "ResvTms", "Owner"}
	}
	return []string{"RptID", "RptEna", "Resv", "DatSet", "ConfRev", "OptFlds", "BufTm", "SqNum", "TrgOps", "IntgPd", "GI", "Owner"}
}

func applyRCBField(info *RCBInfo, name string, v mms.Value) {
	switch name {
	case "RptID":
		info.RptID = v.StrVal
	case "RptEna":
		info.RptEna = v.BoolVal
	case "Resv":
		info.Resv = v.BoolVal
	case "DatSet":
		info.DataSetRef = v.StrVal
	case "ConfRev":
		info.ConfRev = uint32(asUint64(v))
	case "OptFlds":
		info.OptFlds = decodeOptFldsBitString(v)
	case "BufTm":
		info.BufTm = uint32(asUint64(v))
	case "SqNum":
		info.SqNum = uint16(asUint64(v))
	case "TrgOps":
		info.TrgOps = decodeTrgOpsBitString(v)
	case "IntgPd":
		info.IntgPd = uint32(asUint64(v))
	case "EntryID":
		info.EntryID = v.BytesVal
	}
}

func encodeOptFldsBitString(mask int) mms.Value {
	bits := make([]bool, 10)
	if mask&RptOptSeqNum != 0 {
		bits[1] = true
	}
	if mask&RptOptTimeStamp != 0 {
		bits[2] = true
	}
	if mask&RptOptReasonForIncl != 0 {
		bits[3] = true
	}
	if mask&RptOptDataSet != 0 {
		bits[4] = true
	}
	if mask&RptOptDataRef != 0 {
		bits[5] = true
	}
	if mask&RptOptBufOvfl != 0 {
		bits[6] = true
	}
	if mask&RptOptEntryID != 0 {
		bits[7] = true
	}
	if mask&RptOptConfRev != 0 {
		bits[8] = true
	}
	return mms.NewBitString(bits)
}

func decodeOptFldsBitString(v mms.Value) int {
	mask := 0
	if v.GetBit(1) {
		mask |= RptOptSeqNum
	}
	if v.GetBit(2) {
		mask |= RptOptTimeStamp
	}
	if v.GetBit(3) {
		mask |= RptOptReasonForIncl
	}
	if v.GetBit(4) {
		mask |= RptOptDataSet
	}
	if v.GetBit(5) {
		mask |= RptOptDataRef
	}
	if v.GetBit(6) {
		mask |= RptOptBufOvfl
	}
	if v.GetBit(7) {
		mask |= RptOptEntryID
	}
	if v.GetBit(8) {
		mask |= RptOptConfRev
	}
	return mask
}

func encodeTrgOpsBitString(mask int) mms.Value {
	bits := make([]bool, 6)
	if mask&TrgOptDataChanged != 0 {
		bits[1] = true
	}
	if mask&TrgOptQualityChanged != 0 {
		bits[2] = true
	}
	if mask&TrgOptDataUpdate != 0 {
		bits[3] = true
	}
	if mask&TrgOptIntegrity != 0 {
		bits[4] = true
	}
	if mask&TrgOptGI != 0 {
		bits[5] = true
	}
	return mms.NewBitString(bits)
}

func decodeTrgOpsBitString(v mms.Value) int {
	mask := 0
	if v.GetBit(1) {
		mask |= TrgOptDataChanged
	}
	if v.GetBit(2) {
		mask |= TrgOptQualityChanged
	}
	if v.GetBit(3) {
		mask |= TrgOptDataUpdate
	}
	if v.GetBit(4) {
		mask |= TrgOptIntegrity
	}
	if v.GetBit(5) {
		mask |= TrgOptGI
	}
	return mask
}

func decodeReasonBitString(v mms.Value) int {
	mask := 0
	if v.GetBit(1) {
		mask |= ReasonDataChange
	}
	if v.GetBit(2) {
		mask |= ReasonQualityChange
	}
	if v.GetBit(3) {
		mask |= ReasonDataUpdate
	}
	if v.GetBit(4) {
		mask |= ReasonIntegrity
	}
	if v.GetBit(5) {
		mask |= ReasonGI
	}
	if mask == 0 {
		mask = ReasonUnknown
	}
	return mask
}

func asUint64(v mms.Value) uint64 {
	if v.Type == mms.TypeUint {
		return v.UintVal
	}
	if v.Type == mms.TypeInt && v.IntVal > 0 {
		return uint64(v.IntVal)
	}
	return 0
}
