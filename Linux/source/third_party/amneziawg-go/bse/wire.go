// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"encoding/binary"
	"errors"
)

const (
	Marker     = 0xb2
	FullIP     = 0x01
	Fragment   = 0x02
	Control    = 0x03
	RxCaps     = 0x80
	MaxRecords = 64
)

var ErrContainer = errors.New("invalid BSE/2 container")

// Record bodies borrow the authenticated input only until processing completes.
type Record struct {
	Type byte
	Body []byte
}

// Container is returned only after the complete structural validation pass.
type Container struct {
	Records     []Record
	Padding     []byte
	CapsInvalid bool
}

// Parse has no transport, capability, reassembly or delivery side effects.
func Parse(plaintext []byte) (Container, error) {
	if len(plaintext) < 4 || plaintext[0] != Marker || plaintext[1] != 0 {
		return Container{}, ErrContainer
	}
	end := 4 + int(binary.BigEndian.Uint16(plaintext[2:4]))
	if end > len(plaintext) {
		return Container{}, ErrContainer
	}
	result := Container{Padding: plaintext[end:]}
	controls, caps := 0, 0
	for offset := 4; offset < end; {
		if len(result.Records) == MaxRecords || end-offset < 4 {
			return Container{}, ErrContainer
		}
		typ, flags := plaintext[offset], plaintext[offset+1]
		n := int(binary.BigEndian.Uint16(plaintext[offset+2 : offset+4]))
		offset += 4
		if flags != 0 || n > end-offset {
			return Container{}, ErrContainer
		}
		body := plaintext[offset : offset+n]
		offset += n
		switch typ {
		case FullIP:
			// IP validity and AllowedIPs are checked independently for every IP.
		case Fragment:
			if n <= 12 {
				return Container{}, ErrContainer
			}
			start := int(binary.BigEndian.Uint16(body[8:10]))
			total := int(binary.BigEndian.Uint16(body[10:12]))
			if total == 0 || start > total || n-12 > total-start {
				return Container{}, ErrContainer
			}
		case Control:
			controls++
			if controls > 1 || n != 8 || body[0] != 1 || body[1] != 0 || body[6] != 0 || body[7] != 0 {
				return Container{}, ErrContainer
			}
		case RxCaps:
			caps++
		default:
			if typ < 0x80 {
				return Container{}, ErrContainer
			}
		}
		result.Records = append(result.Records, Record{Type: typ, Body: body})
	}
	result.CapsInvalid = caps > 1
	return result, nil
}

// Encode validates the envelope and structural rules before returning wire data.
func Encode(records []Record, padding []byte) ([]byte, error) {
	if len(records) > MaxRecords {
		return nil, ErrContainer
	}
	n := 0
	for _, r := range records {
		if len(r.Body) > 65535-4 || n > 65535-4-len(r.Body) {
			return nil, ErrContainer
		}
		n += 4 + len(r.Body)
	}
	if len(padding) > 65535-4-n {
		return nil, ErrContainer
	}
	buf := make([]byte, 4+n+len(padding))
	buf[0] = Marker
	binary.BigEndian.PutUint16(buf[2:4], uint16(n))
	offset := 4
	for _, r := range records {
		buf[offset] = r.Type
		binary.BigEndian.PutUint16(buf[offset+2:offset+4], uint16(len(r.Body)))
		copy(buf[offset+4:], r.Body)
		offset += 4 + len(r.Body)
	}
	copy(buf[offset:], padding)
	if _, err := Parse(buf); err != nil {
		return nil, err
	}
	return buf, nil
}
