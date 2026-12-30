package iec61850

import (
	"errors"
	"fmt"
	"strings"

	"github.com/weiwentao996/go-iec61850/mms"
)

// GetLogicalDeviceList queries all MMS domains (Logical Devices) on the IED.
func (c *Client) GetLogicalDeviceList() ([]string, error) {
	if !c.IsConnected() {
		return nil, errors.New("iec61850: not connected")
	}
	return c.mmsClient.GetNameList(mms.ObjectClassDomain, "")
}

func (c *Client) getDomainVariables(ldDomain string) ([]string, error) {
	c.mu.RLock()
	cached, ok := c.dirCache[ldDomain]
	c.mu.RUnlock()
	if ok {
		return cached, nil
	}

	vars, err := c.mmsClient.GetNameList(mms.ObjectClassNamedVariable, ldDomain)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.dirCache[ldDomain] = vars
	c.mu.Unlock()
	return vars, nil
}

// ClearDirectoryCache clears cached GetNameList results so subsequent browse calls re-query the IED.
func (c *Client) ClearDirectoryCache() {
	c.mu.Lock()
	c.dirCache = make(map[string][]string)
	c.mu.Unlock()
}

// GetLogicalDeviceDirectory returns all Logical Node names within ldDomain.
func (c *Client) GetLogicalDeviceDirectory(ldDomain string) ([]string, error) {
	if !c.IsConnected() {
		return nil, errors.New("iec61850: not connected")
	}
	vars, err := c.getDomainVariables(ldDomain)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var lns []string
	for _, v := range vars {
		ln := v
		if idx := strings.Index(v, "$"); idx > 0 {
			ln = v[:idx]
		}
		if ln != "" && !seen[ln] {
			seen[ln] = true
			lns = append(lns, ln)
		}
	}
	return lns, nil
}

// GetLogicalNodeDirectory lists children of a Logical Node filtered by ACSI class.
func (c *Client) GetLogicalNodeDirectory(ldDomain, lnName string, acsiClass int) ([]string, error) {
	if !c.IsConnected() {
		return nil, errors.New("iec61850: not connected")
	}

	if acsiClass == ACSIClassDataSet {
		dsList, err := c.mmsClient.GetNameList(mms.ObjectClassNamedVariableList, ldDomain)
		if err != nil {
			return nil, err
		}
		prefix := lnName + "$"
		var out []string
		for _, item := range dsList {
			if strings.HasPrefix(item, prefix) {
				out = append(out, strings.TrimPrefix(item, prefix))
			}
		}
		return out, nil
	}

	vars, err := c.getDomainVariables(ldDomain)
	if err != nil {
		return nil, err
	}

	prefix := lnName + "$"
	seen := make(map[string]bool)
	var out []string

	for _, v := range vars {
		if !strings.HasPrefix(v, prefix) {
			continue
		}
		parts := strings.Split(v, "$")
		if len(parts) < 3 {
			continue
		}
		fc := parts[1]
		name := parts[2]

		switch acsiClass {
		case ACSIClassBRCB:
			if fc == "BR" && len(parts) == 3 && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		case ACSIClassURCB:
			if fc == "RP" && len(parts) == 3 && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		case ACSIClassLCB:
			if fc == "LG" && len(parts) == 3 && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		case ACSIClassSGCB:
			if fc == "SP" && name == "SGCB" && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		case ACSIClassDataObject:
			if fc == "BR" || fc == "RP" || fc == "LG" || fc == "GO" || fc == "GS" || fc == "MS" || fc == "US" {
				continue
			}
			if fc == "SP" && name == "SGCB" {
				continue
			}
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out, nil
}

// GetDataDirectoryFC returns direct child attribute names of dataRef annotated with "[FC]" (e.g. "mag[MX]", "dU[DC]").
func (c *Client) GetDataDirectoryFC(dataRef string) ([]string, error) {
	return c.getDataDirectoryInternal(dataRef, true)
}

// GetDataDirectory returns direct child attribute names of a DO or composite DA without FC annotations.
func (c *Client) GetDataDirectory(dataRef string) ([]string, error) {
	return c.getDataDirectoryInternal(dataRef, false)
}

func (c *Client) getDataDirectoryInternal(dataRef string, includeFC bool) ([]string, error) {
	if !c.IsConnected() {
		return nil, errors.New("iec61850: not connected")
	}
	slash := strings.Index(dataRef, "/")
	if slash <= 0 || slash >= len(dataRef)-1 {
		return nil, fmt.Errorf("iec61850: invalid data reference %q", dataRef)
	}
	domain := dataRef[:slash]
	pathParts := strings.Split(dataRef[slash+1:], ".")
	if len(pathParts) < 2 {
		return nil, fmt.Errorf("iec61850: invalid data reference %q", dataRef)
	}
	lnName := pathParts[0]
	targetTail := pathParts[1:] // e.g. ["H2ppm"] or ["H2ppm", "mag"]

	vars, err := c.getDomainVariables(domain)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]bool)
	var out []string
	prefix := lnName + "$"
	for _, v := range vars {
		if !strings.HasPrefix(v, prefix) {
			continue
		}
		parts := strings.Split(v, "$")
		// parts = [LN, FC, DO, DA1, DA2, ...]
		if len(parts) < 2+len(targetTail)+1 {
			continue
		}
		fc := parts[1]
		match := true
		for i, want := range targetTail {
			if parts[2+i] != want {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		child := parts[2+len(targetTail)]
		entry := child
		if includeFC {
			entry = fmt.Sprintf("%s[%s]", child, fc)
		}
		if !seen[entry] {
			seen[entry] = true
			out = append(out, entry)
		}
	}
	return out, nil
}

// GetDataSetDirectory returns the ordered member references of a DataSet in "domain/LN.DO[FC]" notation.
func (c *Client) GetDataSetDirectory(dsRef string) ([]string, bool, error) {
	if !c.IsConnected() {
		return nil, false, errors.New("iec61850: not connected")
	}
	listName, err := toMMSDataSetName(dsRef)
	if err != nil {
		return nil, false, err
	}
	members, deletable, err := c.mmsClient.GetNamedVariableListAttributes(listName)
	if err != nil {
		return nil, false, fmt.Errorf("GetDataSetDirectory(%s): %w", dsRef, err)
	}
	out := make([]string, 0, len(members))
	for _, m := range members {
		raw := m.ItemID
		if m.DomainID != "" {
			raw = m.DomainID + "/" + m.ItemID
		}
		normRef, fc := NormalizeMMSRef(raw)
		if fc != "" {
			out = append(out, fmt.Sprintf("%s[%s]", normRef, fc))
		} else {
			out = append(out, normRef)
		}
	}
	return out, deletable, nil
}
