package sslxplorer

import (
	"bufio"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"time"
)

// StartTLS protocols: the plain-text exchange that turns a connection into
// TLS, like `openssl s_client -starttls`.
const (
	startNone = "none" // direct TLS, no exchange
	startAuto = "auto" // by port: startByPort, else none
)

// startPorts is each protocol's default port, used when the target has none.
var startPorts = map[string]string{
	"smtp":     "25",
	"imap":     "143",
	"pop3":     "110",
	"ftp":      "21",
	"ldap":     "389",
	"postgres": "5432",
}

// startByPort picks the protocol for "auto": ports where these protocols
// always start in plain text (their TLS-only ports, e.g. 465, 993, 636, are
// direct TLS and not listed).
var startByPort = map[string]string{
	"25": "smtp", "587": "smtp",
	"143":  "imap",
	"110":  "pop3",
	"21":   "ftp",
	"389":  "ldap",
	"5432": "postgres",
}

// StartTLSProtocols lists the protocols -starttls accepts besides auto and
// none, in the order they are shown.
var StartTLSProtocols = []string{"smtp", "imap", "pop3", "ftp", "ldap", "postgres"}

// pickStartTLS resolves the request's StartTLS choice ("" = auto) and the
// target's port ("" = not given) into the protocol to speak ("" = direct
// TLS) and the port to connect to.
func pickStartTLS(choice, port string) (proto, outPort string, err error) {
	choice = strings.ToLower(strings.TrimSpace(choice))
	switch choice {
	case "", startAuto:
		if port == "" {
			return "", "443", nil
		}
		return startByPort[port], port, nil
	case startNone:
		if port == "" {
			port = "443"
		}
		return "", port, nil
	}
	def, ok := startPorts[choice]
	if !ok {
		return "", "", fmt.Errorf("STARTTLS %q: use auto, none or one of %s", choice, strings.Join(StartTLSProtocols, ", "))
	}
	if port == "" {
		port = def
	}
	return choice, port, nil
}

// startTLS runs the protocol's exchange on conn until the server is ready
// for the TLS handshake. It stops at the deadline.
func startTLS(conn net.Conn, proto string, deadline time.Time) error {
	conn.SetDeadline(deadline)
	defer conn.SetDeadline(time.Time{})

	var err error
	switch proto {
	case "postgres":
		err = startPostgres(conn)
	case "ldap":
		err = startLDAP(conn)
	default:
		br := bufio.NewReader(conn)
		tp := textproto.NewReader(br)
		switch proto {
		case "smtp":
			err = startSMTP(conn, tp)
		case "imap":
			err = startIMAP(conn, tp)
		case "pop3":
			err = startPOP3(conn, tp)
		case "ftp":
			err = startFTP(conn, tp)
		}
		if err == nil && br.Buffered() > 0 {
			err = errors.New("the server sent data before the TLS handshake")
		}
	}
	if err != nil {
		msg := dialError(err)
		if msg == "timed out" {
			// A direct TLS port waits for the client's handshake and says
			// nothing, so the exchange times out.
			msg += " waiting for the server (a direct TLS port? then STARTTLS none)"
		}
		return fmt.Errorf("STARTTLS (%s) failed: %s", proto, msg)
	}
	return nil
}

// said shortens a server reply for an error message.
func said(s string) error {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return errors.New("the server said: " + s)
}

func send(w io.Writer, line string) error {
	_, err := io.WriteString(w, line+"\r\n")
	return err
}

// startSMTP: greeting 220, EHLO (STARTTLS must be offered), STARTTLS → 220.
func startSMTP(w io.Writer, tp *textproto.Reader) error {
	if _, _, err := tp.ReadResponse(220); err != nil {
		return replyError(err)
	}
	if err := send(w, "EHLO dvool"); err != nil {
		return err
	}
	_, msg, err := tp.ReadResponse(250)
	if err != nil {
		return replyError(err)
	}
	offered := false
	for _, l := range strings.Split(msg, "\n") {
		if f := strings.Fields(l); len(f) > 0 && strings.EqualFold(f[0], "STARTTLS") {
			offered = true
		}
	}
	if !offered {
		return errors.New("the server does not offer STARTTLS")
	}
	if err := send(w, "STARTTLS"); err != nil {
		return err
	}
	if _, _, err := tp.ReadResponse(220); err != nil {
		return replyError(err)
	}
	return nil
}

// startFTP: greeting 220, AUTH TLS → 234 (RFC 4217).
func startFTP(w io.Writer, tp *textproto.Reader) error {
	if _, _, err := tp.ReadResponse(220); err != nil {
		return replyError(err)
	}
	if err := send(w, "AUTH TLS"); err != nil {
		return err
	}
	if _, _, err := tp.ReadResponse(234); err != nil {
		return replyError(err)
	}
	return nil
}

// replyError turns a wrong reply code into "the server said: …".
func replyError(err error) error {
	var pe *textproto.Error
	if errors.As(err, &pe) {
		return said(fmt.Sprintf("%d %s", pe.Code, pe.Msg))
	}
	var pr textproto.ProtocolError
	if errors.As(err, &pr) {
		return said(string(pr))
	}
	return err
}

// startPOP3: greeting +OK, STLS → +OK (RFC 2595).
func startPOP3(w io.Writer, tp *textproto.Reader) error {
	for _, cmd := range []string{"", "STLS"} {
		if cmd != "" {
			if err := send(w, cmd); err != nil {
				return err
			}
		}
		line, err := tp.ReadLine()
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, "+OK") {
			return said(line)
		}
	}
	return nil
}

// startIMAP: greeting "* OK", "a1 STARTTLS" → "a1 OK" (RFC 3501);
// untagged lines in between are skipped.
func startIMAP(w io.Writer, tp *textproto.Reader) error {
	line, err := tp.ReadLine()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.ToUpper(line), "* OK") {
		return said(line)
	}
	if err := send(w, "a1 STARTTLS"); err != nil {
		return err
	}
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return err
		}
		if strings.HasPrefix(line, "* ") {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(line), "A1 OK") {
			return nil
		}
		return said(line)
	}
}

// pgSSLRequest is PostgreSQL's SSLRequest: length 8, code 80877103.
var pgSSLRequest = []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}

// startPostgres: SSLRequest → 'S' (yes) or 'N' (no TLS on this server).
func startPostgres(rw io.ReadWriter) error {
	if _, err := rw.Write(pgSSLRequest); err != nil {
		return err
	}
	var b [1]byte
	if _, err := io.ReadFull(rw, b[:]); err != nil {
		return err
	}
	switch b[0] {
	case 'S':
		return nil
	case 'N':
		return errors.New("the server does not support TLS")
	}
	return fmt.Errorf("unexpected reply %q to SSLRequest", b[0])
}

// ldapStartTLS is an LDAP ExtendedRequest (message 1) for StartTLS,
// OID 1.3.6.1.4.1.1466.20037 (RFC 4511).
var ldapStartTLS = append([]byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16},
	"1.3.6.1.4.1.1466.20037"...)

// maxLDAPReply caps the ExtendedResponse read.
const maxLDAPReply = 16 << 10

// startLDAP: StartTLS ExtendedRequest → ExtendedResponse with result 0.
func startLDAP(rw io.ReadWriter) error {
	if _, err := rw.Write(ldapStartTLS); err != nil {
		return err
	}
	msg, err := readBER(rw)
	if err != nil {
		return err
	}
	var reply struct {
		ID   int
		Resp asn1.RawValue
	}
	if _, err := asn1.UnmarshalWithParams(msg, &reply, ""); err != nil || reply.Resp.Class != asn1.ClassApplication || reply.Resp.Tag != 24 {
		return errors.New("not an LDAP ExtendedResponse")
	}
	// The response starts with resultCode (ENUMERATED), then matchedDN and
	// diagnosticMessage (OCTET STRINGs).
	var code asn1.Enumerated
	rest, err := asn1.Unmarshal(reply.Resp.Bytes, &code)
	if err != nil {
		return errors.New("not an LDAP ExtendedResponse")
	}
	if code == 0 {
		return nil
	}
	text := fmt.Sprintf("LDAP result %d", code)
	var matched, message []byte
	if rest, err = asn1.Unmarshal(rest, &matched); err == nil {
		if _, err = asn1.Unmarshal(rest, &message); err == nil && len(message) > 0 {
			text += " " + string(message)
		}
	}
	return said(text)
}

// readBER reads one BER element (tag, length, contents) from r.
func readBER(r io.Reader) ([]byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	n := int(head[1])
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 4 {
			return nil, errors.New("not an LDAP message")
		}
		lb := make([]byte, k)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		head = append(head, lb...)
		var buf [4]byte
		copy(buf[4-k:], lb)
		n = int(binary.BigEndian.Uint32(buf[:]))
	}
	if n > maxLDAPReply {
		return nil, errors.New("LDAP reply too large")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(head, body...), nil
}
