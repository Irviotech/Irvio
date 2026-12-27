// IRVIO Project — SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Irviodotnet/Irvio/internal/localapi"
	v "github.com/Irviodotnet/Irvio/proto/irvio/local/v1"
	"os"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return errors.New("missing operation")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, e := localapi.Dial(ctx, localapi.DefaultSocketPath)
	if e != nil {
		return e
	}
	defer c.Close()
	switch os.Args[1] {
	case "members":
		type member struct {
			Peer      string
			Name      string
			Connected bool
		}
		result := []member{}
		var rev uint64
		for offset := uint32(0); ; {
			s, e := c.GetPrivateState(ctx, offset, 32)
			if e != nil {
				return e
			}
			if offset != 0 && s.Revision != rev {
				return errors.New("membership changed; refresh")
			}
			rev = s.Revision
			for _, m := range s.Members {
				if m.Allowed {
					result = append(result, member{m.PeerId, m.Name, m.GetConnected()})
				}
			}
			offset += uint32(len(s.Members))
			if offset >= s.MemberCount {
				break
			}
			if len(s.Members) == 0 {
				return errors.New("incomplete member list")
			}
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "invite":
		r, e := c.PrivateCommand(ctx, &v.PrivateCommand{Action: v.PrivateAction_PRIVATE_ACTION_CREATE_INVITATION, LifetimeSeconds: 3600, AutoApprove: true})
		if e == nil {
			fmt.Println(r.InvitationLink)
		}
		return e
	case "revoke":
		if len(os.Args) != 3 {
			return errors.New("missing peer")
		}
		_, e := c.PrivateCommand(ctx, &v.PrivateCommand{Action: v.PrivateAction_PRIVATE_ACTION_REVOKE_MEMBER, PeerId: os.Args[2]})
		return e
	}
	return errors.New("unsupported operation")
}
