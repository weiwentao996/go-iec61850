package iec61850

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/weiwentao996/go-iec61850/mms"
)

// ReadSGCB reads ActSG, NumOfSG, and EditSG from <ldDomain>/LLN0.SGCB.
func (c *Client) ReadSGCB(ldDomain string) (*SGCBInfo, error) {
	if !c.IsConnected() {
		return nil, errors.New("iec61850: not connected")
	}
	names := []mms.ObjectName{
		mms.DomainObject(ldDomain, "LLN0$SP$SGCB$ActSG"),
		mms.DomainObject(ldDomain, "LLN0$SP$SGCB$NumOfSG"),
		mms.DomainObject(ldDomain, "LLN0$SP$SGCB$EditSG"),
	}
	vals, err := c.mmsClient.ReadVariables(names)
	if err != nil {
		return nil, fmt.Errorf("ReadSGCB(%s): %w", ldDomain, err)
	}
	if len(vals) < 2 {
		return nil, fmt.Errorf("ReadSGCB(%s): short response (%d)", ldDomain, len(vals))
	}
	if vals[0].Type == mms.TypeError || vals[1].Type == mms.TypeError {
		return nil, fmt.Errorf("ReadSGCB(%s): SGCB unavailable", ldDomain)
	}
	info := &SGCBInfo{
		ActSG:   uint32(asUint64(vals[0])),
		NumOfSG: uint32(asUint64(vals[1])),
	}
	if len(vals) >= 3 && vals[2].Type != mms.TypeError {
		info.EditSG = uint32(asUint64(vals[2]))
	}
	return info, nil
}

// WriteSettings performs the standard IEC 61850 SGCB edit transaction:
// 1. SelectEditSG (write LLN0$SP$SGCB$EditSG)
// 2. Write each setting attribute with FC=SE
// 3. ConfirmEditSGValues (write LLN0$SP$SGCB$CnfEdit = true)
func (c *Client) WriteSettings(ldDomain string, targetSG int, items []SettingWriteItem) error {
	if !c.IsConnected() {
		return errors.New("iec61850: not connected")
	}
	if len(items) == 0 {
		return errors.New("iec61850: no setting items to write")
	}

	if targetSG <= 0 {
		sgcb, err := c.ReadSGCB(ldDomain)
		if err != nil {
			return err
		}
		targetSG = int(sgcb.ActSG)
		if targetSG <= 0 {
			targetSG = 1
		}
	}

	editSGObj := mms.DomainObject(ldDomain, "LLN0$SP$SGCB$EditSG")
	codes, err := c.mmsClient.WriteVariables([]mms.ObjectName{editSGObj}, []mms.Value{mms.NewUint(uint64(targetSG))})
	if err != nil || (len(codes) > 0 && codes[0] != 0) {
		return fmt.Errorf("SelectEditSG(%d) failed: err=%v code=%v", targetSG, err, codes)
	}

	abortEdit := func() {
		_, _ = c.mmsClient.WriteVariables([]mms.ObjectName{editSGObj}, []mms.Value{mms.NewUint(0)})
	}

	for _, it := range items {
		if err := c.WriteValue(it.ObjectRef, "SE", it.MmsType, it.Value); err != nil {
			abortEdit()
			return fmt.Errorf("write SE %s failed: %w", it.ObjectRef, err)
		}
	}

	cnfObj := mms.DomainObject(ldDomain, "LLN0$SP$SGCB$CnfEdit")
	codes, err = c.mmsClient.WriteVariables([]mms.ObjectName{cnfObj}, []mms.Value{mms.NewBool(true)})
	if err != nil || (len(codes) > 0 && codes[0] != 0) {
		abortEdit()
		return fmt.Errorf("ConfirmEditSGValues failed: err=%v code=%v", err, codes)
	}
	return nil
}

// OperateControl executes a controllable DataObject (e.g. "CN_PAS6567MONT/SIML1.StartWorkYk").
// It reads ctlModel from the IED and executes Direct or SBOw automatically.
func (c *Client) OperateControl(objRef string, ctlVal bool, testMode bool) (*ControlResult, error) {
	if !c.IsConnected() {
		return nil, errors.New("iec61850: not connected")
	}

	cleanRef := strings.TrimSpace(objRef)
	cleanRef = strings.TrimSuffix(cleanRef, ".Oper.ctlVal")
	cleanRef = strings.TrimSuffix(cleanRef, ".Oper")

	// Clear any previous LastApplError.
	c.mu.Lock()
	c.lastApplError = nil
	c.mu.Unlock()

	ctlModel := ControlModelDirectNormal
	if v, err := c.ReadObject(cleanRef+".ctlModel", "CF"); err == nil {
		if v.Type == mms.TypeInt {
			ctlModel = int(v.IntVal)
		} else if v.Type == mms.TypeUint {
			ctlModel = int(v.UintVal)
		}
	}

	res := &ControlResult{ControlModel: ctlModel}
	if ctlModel == ControlModelStatusOnly {
		res.LastErrorStr = "status-only"
		return res, fmt.Errorf("object %s is status-only (ctlModel=0)", cleanRef)
	}

	// Build Oper / SBOw MMS structure matching the server's TypeSpecification.
	operName, err := toMMSObjectName(cleanRef+".Oper", "CO")
	if err != nil {
		return res, err
	}
	operVal := c.buildControlStruct(operName, ctlVal, testMode)

	switch ctlModel {
	case ControlModelSBONormal:
		sboName, err := toMMSObjectName(cleanRef+".SBO", "CO")
		if err != nil {
			return res, err
		}
		vals, err := c.mmsClient.ReadVariables([]mms.ObjectName{sboName})
		if err != nil || len(vals) == 0 || vals[0].Type == mms.TypeError || vals[0].StrVal == "" {
			c.captureApplError(res)
			return res, fmt.Errorf("control SBO select(%s) failed: err=%v addCause=%d", cleanRef, err, res.AddCause)
		}
	case ControlModelSBOEnhanced:
		sbowName, err := toMMSObjectName(cleanRef+".SBOw", "CO")
		if err != nil {
			return res, err
		}
		sbowVal := c.buildControlStruct(sbowName, ctlVal, testMode)
		codes, err := c.mmsClient.WriteVariables([]mms.ObjectName{sbowName}, []mms.Value{sbowVal})
		if err != nil || (len(codes) > 0 && codes[0] != 0) {
			c.captureApplError(res)
			res.LastError = firstErrCode(codes)
			return res, fmt.Errorf("control SBOw selectWithValue(%s) failed: err=%v code=%d addCause=%d", cleanRef, err, res.LastError, res.AddCause)
		}
	}

	codes, err := c.mmsClient.WriteVariables([]mms.ObjectName{operName}, []mms.Value{operVal})
	if err != nil || (len(codes) > 0 && codes[0] != 0) {
		c.captureApplError(res)
		res.LastError = firstErrCode(codes)
		if err != nil {
			res.LastErrorStr = err.Error()
		} else {
			res.LastErrorStr = fmt.Sprintf("DataAccessError(%d)", res.LastError)
		}
		return res, fmt.Errorf("control operate(%s) failed: %s addCause=%d", cleanRef, res.LastErrorStr, res.AddCause)
	}

	res.Success = true
	return res, nil
}

func (c *Client) buildControlStruct(target mms.ObjectName, ctlVal, testMode bool) mms.Value {
	nowMs := time.Now().UnixMilli()
	origin := mms.NewStruct(
		mms.NewInt(2), // station-control
		mms.NewOctetString([]byte("hkim-61850")),
	)
	checkBits := mms.NewBitString([]bool{false, false}) // synchrocheck=0, interlock-check=0

	// Query server's exact Oper/SBOw struct schema (handles optional operTm field automatically).
	if spec, err := c.mmsClient.GetVariableAccessAttributes(target); err == nil && spec != nil && len(spec.Elements) > 0 {
		elems := make([]mms.Value, 0, len(spec.Elements))
		for _, f := range spec.Elements {
			switch f.Name {
			case "ctlVal":
				elems = append(elems, mms.NewBool(ctlVal))
			case "operTm":
				elems = append(elems, mms.NewUtcTime(0))
			case "origin":
				elems = append(elems, origin)
			case "ctlNum":
				elems = append(elems, mms.NewUint(1))
			case "T":
				elems = append(elems, mms.NewUtcTime(nowMs))
			case "Test":
				elems = append(elems, mms.NewBool(testMode))
			case "Check":
				elems = append(elems, checkBits)
			default:
				elems = append(elems, mms.NewUint(0))
			}
		}
		return mms.NewStruct(elems...)
	}

	// Standard 6-element SPC Oper structure fallback.
	return mms.NewStruct(
		mms.NewBool(ctlVal),
		origin,
		mms.NewUint(1),
		mms.NewUtcTime(nowMs),
		mms.NewBool(testMode),
		checkBits,
	)
}

func (c *Client) captureApplError(res *ControlResult) {
	// Wait briefly for an in-flight LastApplError InformationReport if one just arrived.
	time.Sleep(30 * time.Millisecond)
	c.mu.RLock()
	ae := c.lastApplError
	c.mu.RUnlock()
	if ae != nil && time.Since(ae.at) < 2*time.Second {
		res.ApplError = ae.errorVal
		res.AddCause = ae.addCause
	}
}

func firstErrCode(codes []int) int {
	if len(codes) > 0 {
		return codes[0]
	}
	return 0
}
