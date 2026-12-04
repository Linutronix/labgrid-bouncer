// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
)

// ErrNoReply is Exchange's error when the request was sent and no
// reply line came back.
var ErrNoReply = errors.New("no reply")

// Exchange writes req and a newline to c and reads one reply line of
// at most max bytes (a longer one is returned, without an error, cut
// at max+1 bytes for the caller to refuse). extra says whether data
// follows the line.
// A failed write does not hide a reply the daemon sent before it
// closed: the reply is still read within c's deadline, and the write
// error is returned only when no reply line can be read.
func Exchange(c net.Conn, req []byte, max int) (line []byte, extra bool, err error) {
	_, werr := c.Write(append(req, '\n'))
	br := bufio.NewReader(io.LimitReader(c, int64(max)+1))
	line, rerr := br.ReadBytes('\n')
	switch {
	case rerr == nil:
		return line, br.Buffered() > 0, nil
	case len(line) > max:
		return line, false, nil
	case werr != nil:
		return nil, false, werr
	default:
		return nil, false, fmt.Errorf("%w: %w", ErrNoReply, rerr)
	}
}
