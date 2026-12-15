package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	apiv1 "github.com/dns3l/dns3l-go/api"
	"github.com/rodaine/table"
)

var ansiEscapeRegexp = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func WriteJSON(out io.Writer, body []byte) error {
	body = append([]byte(nil), body...)
	if len(body) == 0 {
		_, err := fmt.Fprintln(out, "{}")
		return err
	}
	_, err := out.Write(body)
	if err != nil {
		return err
	}
	if body[len(body)-1] != '\n' {
		_, err = fmt.Fprintln(out)
	}
	return err
}

// WriteJSONList encodes a list as JSON, writing "[]" for empty lists.
func WriteJSONList[T any](out io.Writer, list []T) error {
	if len(list) == 0 {
		_, err := fmt.Fprintln(out, "[]")
		return err
	}
	body, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return WriteJSON(out, body)
}

// StreamJSON copies a raw JSON response body to out without buffering it.
// Like WriteJSON, it writes "{}" for an empty body and ensures a trailing newline.
func StreamJSON(out io.Writer, body io.ReadCloser) error {
	return streamWithNewline(out, body, "{}")
}

// StreamPEM copies a raw PEM response body to out without buffering it,
// ensuring a trailing newline.
func StreamPEM(out io.Writer, body io.ReadCloser) error {
	return streamWithNewline(out, body, "")
}

func streamWithNewline(out io.Writer, body io.ReadCloser, emptyFallback string) error {
	defer func() {
		_ = body.Close()
	}()
	tw := &tailWriter{w: out}
	if _, err := io.Copy(tw, body); err != nil {
		return err
	}
	if tw.n == 0 {
		if emptyFallback == "" {
			return nil
		}
		_, err := fmt.Fprintln(out, emptyFallback)
		return err
	}
	if tw.last != '\n' {
		_, err := fmt.Fprintln(out)
		return err
	}
	return nil
}

// tailWriter tracks the number of bytes and the last byte written.
type tailWriter struct {
	w    io.Writer
	n    int64
	last byte
}

func (t *tailWriter) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if n > 0 {
		t.n += int64(n)
		t.last = p[n-1]
	}
	return n, err
}

func PrintInfo(out io.Writer, info *apiv1.ServerInfo, color bool) error {
	if info == nil {
		return nil
	}
	rows := [][]string{}
	if info.Version != nil {
		rows = append(rows, []string{"daemon", info.Version.Daemon})
		rows = append(rows, []string{"api", info.Version.API})
	}
	if info.Contact != nil {
		rows = append(rows, []string{"contact url", info.Contact.URL})
		rows = append(rows, []string{"contact email", strings.Join(info.Contact.EMail, ", ")})
	}
	if info.Renewal != nil {
		lastRun := ""
		if info.Renewal.LastRun != nil {
			lastRun = info.Renewal.LastRun.Format(time.RFC3339Nano)
		}
		rows = append(rows, []string{"renewal last run", lastRun})
		rows = append(rows, []string{"renewal successful", fmt.Sprint(info.Renewal.Successful)})
		rows = append(rows, []string{"renewal failed", fmt.Sprint(info.Renewal.Failed)})
	}
	return printKeyValues(out, rows, color)
}

func PrintDNSHandlers(out io.Writer, handlers []*apiv1.DNSHandlerInfo, color bool) error {
	tbl := newOutputTable(out, "ID", "NAME", "FEATURES", "ZONE_NESTING")
	for _, h := range handlers {
		if h == nil {
			continue
		}
		tbl.AddRow(h.ID, h.Name, strings.Join(h.Feature, ","), boolText(h.ZoneNesting, color))
	}
	tbl.Print()
	return nil
}

func PrintDNSRootzones(out io.Writer, rootzones []*apiv1.DNSRootzoneInfo, _ bool) error {
	tbl := newOutputTable(out, "ROOT", "AUTODNS", "ACMEDNS", "CA")
	for _, rz := range rootzones {
		if rz == nil {
			continue
		}
		tbl.AddRow(rz.Root, rz.AutoDNS, rz.AcmeDNS, strings.Join(rz.CA, ","))
	}
	tbl.Print()
	return nil
}

func PrintCAs(out io.Writer, cas []*apiv1.CAInfo, color bool) error {
	tbl := newOutputTable(out, "ID", "NAME", "TYPE", "ACME", "ENABLED", "VALID", "ISSUED", "ROOTZONES")
	for _, ca := range cas {
		if ca == nil {
			continue
		}
		tbl.AddRow(
			ca.ID, ca.Name, ca.Type, boolText(ca.IsAcme, color), boolText(ca.Enabled, color),
			ca.TotalValid, ca.TotalIssued, strings.Join(ca.Rootzones, ","))
	}
	tbl.Print()
	return nil
}

func PrintCA(out io.Writer, ca *apiv1.CAInfo, color bool) error {
	if ca == nil {
		return nil
	}
	return printKeyValues(out, [][]string{
		{"id", ca.ID},
		{"name", ca.Name},
		{"description", ca.Description},
		{"type", ca.Type},
		{"acme", boolText(ca.IsAcme, color)},
		{"enabled", boolText(ca.Enabled, color)},
		{"valid", fmt.Sprint(ca.TotalValid)},
		{"issued", fmt.Sprint(ca.TotalIssued)},
		{"url", ca.URL},
		{"roots", ca.Roots},
		{"rootzones", strings.Join(ca.Rootzones, ", ")},
	}, color)
}

func PrintCerts(out io.Writer, footerStr string, certs []*apiv1.CertInfoWithCA, color, noca bool) error {
	tblhdr := []string{"NAME", "CA", "VALID", "VALID_TO", "WILDCARD", "CLAIMED_BY", "ISSUER", "RENEWALS", "ACCESSES"}
	if noca {
		tblhdr = slices.Delete(tblhdr, 1, 2)
	}
	tbl := newOutputTable(out, tblhdr...)
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		claimedBy := strings.TrimSpace(cert.ClaimedBy.Name)
		if cert.ClaimedBy.EMail != "" {
			claimedBy = strings.TrimSpace(claimedBy + " <" + cert.ClaimedBy.EMail + ">")
		}
		vals := []any{cert.Name, cert.CA, boolText(cert.Valid, color), cert.ValidTo, boolText(cert.Wildcard, color),
			claimedBy, cert.IssuerCN, cert.RenewCount, cert.AccessCount}
		if noca {
			vals = slices.Delete(vals, 1, 2)
		}
		tbl.AddRow(vals...)

	}
	tbl.Print()
	if footerStr != "" {
		if _, err := fmt.Fprintf(out, "[%s]\n", footerStr); err != nil {
			return err
		}
	}
	return nil
}

func PrintCert(out io.Writer, cert *apiv1.CertInfo, color bool) error {
	if cert == nil {
		return nil
	}
	return printCert(out, cert, nil, color)
}

func PrintCertWithCA(out io.Writer, cert *apiv1.CertInfoWithCA, color bool) error {
	if cert == nil {
		return nil
	}
	return printCert(out, &cert.CertInfo, &cert.CA, color)
}

func printCert(out io.Writer, cert *apiv1.CertInfo, ca *string, color bool) error {
	tbl := [][]string{
		{"name", cert.Name},
		{"valid", boolText(cert.Valid, color)},
		{"valid to", cert.ValidTo},
		{"claimed on", cert.ClaimedOn},
		{"claimed by", strings.TrimSpace(cert.ClaimedBy.Name + " <" + cert.ClaimedBy.EMail + ">")},
		{"wildcard", boolText(cert.Wildcard, color)},
		{"subject cn", cert.SubjectCN},
		{"issuer cn", cert.IssuerCN},
		{"serial", cert.Serial},
		{"next renewal", cert.NextRenewal},
		{"renew count", fmt.Sprint(cert.RenewCount)},
		{"last access", cert.LastAccess},
		{"access count", fmt.Sprint(cert.AccessCount)},
	}

	if ca != nil {
		tbl = slices.Insert(tbl, 1, []string{"ca", *ca})
	}

	return printKeyValues(out, tbl, color)
}

func PrintCertResources(out io.Writer, resources *apiv1.CertResources, check bool, color bool) error {
	if resources == nil {
		return nil
	}
	first := true
	for _, name := range pemResourceOrder {
		value := resourceByName(*resources, name)
		if strings.TrimSpace(value) == "" {
			continue
		}
		if check {
			if err := ValidatePEM([]byte(value)); err != nil {
				return fmt.Errorf("validate PEM resource %s: %w", name, err)
			}
		}
		if !first {
			if _, err := fmt.Fprintln(out); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(out, pemResourceCaption(name, color)); err != nil {
			return err
		}
		if _, err := fmt.Fprint(out, value); err != nil {
			return err
		}
		if !strings.HasSuffix(value, "\n") {
			if _, err := fmt.Fprintln(out); err != nil {
				return err
			}
		}
		first = false
	}
	return nil
}

func pemResourceCaption(name string, color bool) string {
	caption := pemResourceLabels[name]
	if caption == "" {
		caption = name
	}
	caption = "######## " + caption + " ########"
	if !color {
		return caption
	}
	return "\033[1;36m" + caption + "\033[0m"
}

func printKeyValues(out io.Writer, rows [][]string, _ bool) error {
	tbl := newOutputTable(out, "FIELD", "VALUE").WithPrintHeaders(false)
	for _, row := range rows {
		if len(row) < 2 || strings.TrimSpace(row[1]) == "" {
			continue
		}
		tbl.AddRow(row[0]+":", row[1])
	}
	tbl.Print()
	return nil
}

func newOutputTable(out io.Writer, headers ...string) table.Table {
	headerValues := make([]interface{}, len(headers))
	for i, header := range headers {
		headerValues[i] = header
	}
	return table.New(headerValues...).
		WithWriter(out).
		WithPadding(2).
		WithWidthFunc(visibleWidth)
}

func visibleWidth(value string) int {
	return len([]rune(ansiEscapeRegexp.ReplaceAllString(value, "")))
}

func boolText(value bool, color bool) string {
	text := "false"
	code := "31"
	if value {
		text = "true"
		code = "32"
	}
	if !color {
		return text
	}
	return "\033[" + code + "m" + text + "\033[0m"
}

func SupportsColor(file *os.File) bool {
	stat, err := file.Stat()
	if err != nil {
		return false
	}
	if stat.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	term := strings.ToLower(os.Getenv("TERM"))
	return term != "" && term != "dumb"
}
