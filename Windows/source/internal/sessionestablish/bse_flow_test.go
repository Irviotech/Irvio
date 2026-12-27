// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package sessionestablish

import (
	"bytes"
	"context"
	"github.com/Irviodotnet/Irvio/internal/awg"
	irviov1 "github.com/Irviodotnet/Irvio/proto/irvio/v1"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type bseTestProcessor struct {
	cancel            context.CancelFunc
	base              testOfferProcessor
	hp                awg.HeaderProtectionKey
	fault             string
	aborts            atomic.Uint64
	badCleanupContext atomic.Bool
}

type bseTamperCarrier struct {
	Carrier
	key    crypto.PrivKey
	now    time.Time
	attack string
}

func (c bseTamperCarrier) Exchange(ctx context.Context, remote peer.ID, request []byte) ([]byte, error) {
	wire, err := c.Carrier.Exchange(ctx, remote, request)
	if err != nil {
		return nil, err
	}
	verified, err := VerifyForRecipient(request, remote, c.now, DefaultPolicy())
	if err != nil {
		return nil, err
	}
	response, err := Verify(wire, remote, verified.Signer, c.now, DefaultPolicy())
	if err != nil {
		return nil, err
	}
	a := response.Payload.GetAnswer()
	if a == nil {
		return wire, nil
	}
	switch c.attack {
	case "tamper-strip":
		a.BseProfile = nil
	case "tamper-cipher":
		a.BseProfile.EncryptedHp[45] ^= 1
	case "tamper-lease":
		a.ProvisionalGrant.Generation++
	case "tamper-final":
		a.AwgProfileHash[0] ^= 1
	}
	return Seal(c.key, response.Payload, c.now, DefaultPolicy())
}

func (p *bseTestProcessor) ProcessOffer(ctx context.Context, end EndPeerContext, offer *irviov1.SessionOffer) (AnswerResult, error) {
	r, err := p.base.ProcessOffer(ctx, end, offer)
	r.BSEHeaderProtection = p.hp
	r.AWGProfileHash = [32]byte{9}
	r.Abort = func(ctx context.Context) error {
		p.aborts.Add(1)
		deadline, ok := ctx.Deadline()
		if ctx.Err() != nil || !ok || time.Until(deadline) > 5*time.Second {
			p.badCleanupContext.Store(true)
		}
		return nil
	}
	switch p.fault {
	case "abort-hp":
		r.BSEHeaderProtection = awg.HeaderProtectionKey{}
	case "abort-grant":
		r.ProvisionalGrant.LeaseId = nil
	case "abort-result":
		r.ExitControlPort = 0
	case "abort-context":
		p.cancel()
	}
	return r, err
}

func TestBSESessionDeliveryAndModeFence(t *testing.T) {
	for _, scenario := range []string{"bse", "client-required", "exit-required", "wrong-template", "tamper-strip", "tamper-cipher", "tamper-lease", "tamper-final", "abort-hp", "abort-grant", "abort-result", "abort-context"} {
		t.Run(scenario, func(t *testing.T) {
			now := time.Now().Truncate(time.Millisecond)
			clientKey, client := transcriptIdentity(t)
			exitKey, exit := transcriptIdentity(t)
			_, broker := transcriptIdentity(t)
			descriptor := signedDescriptorBinding(t, exitKey, exit, now)
			clientDescriptor := signedDescriptorBinding(t, clientKey, client, now)
			processor := &bseTestProcessor{base: testOfferProcessor{now: now, exit: exit}, hp: awg.HeaderProtectionKey{77}}
			processor.fault = scenario
			attemptContext, cancel := context.WithCancel(context.Background())
			defer cancel()
			processor.cancel = cancel
			clientTemplate, exitTemplate := [32]byte{1}, [32]byte{1}
			if scenario == "client-required" {
				exitTemplate = [32]byte{}
			}
			if scenario == "exit-required" {
				clientTemplate = [32]byte{}
			}
			if scenario == "wrong-template" {
				exitTemplate = [32]byte{2}
			}
			responder, err := NewResponder(ResponderOptions{Local: exit, PrivateKey: exitKey, Descriptor: func() DescriptorBinding { return descriptor }, NetworkGeneration: func() uint64 { return 12 }, Authorizer: AllowCompatiblePeer{}, Processor: processor, Now: func() time.Time { return now }, BSETemplateHash: exitTemplate})
			if err != nil {
				t.Fatal(err)
			}
			defer responder.Close()
			initiator, err := NewInitiator(InitiatorOptions{Local: client, PrivateKey: clientKey, LocalAWGKeyEpoch: 2, SignedAnnouncement: clientDescriptor.SignedEnvelope, NetworkGeneration: 11, RuntimeGeneration: 13, AWGProfileHash: [32]byte{1}, BSETemplateHash: clientTemplate, Now: func() time.Time { return now }})
			if err != nil {
				t.Fatal(err)
			}
			var carrier Carrier = responderCarrier{responder: responder, broker: broker}
			if strings.HasPrefix(scenario, "tamper-") {
				carrier = bseTamperCarrier{carrier, exitKey, now, scenario}
			}
			result, err := initiator.Establish(attemptContext, carrier, exit, "DE", descriptor, OfferFactoryFunc(func(context.Context, ReadyContext) (*irviov1.IceOffer, error) {
				return testWireOffer(client, exit, now), nil
			}), true, false)
			if strings.HasPrefix(scenario, "abort-") {
				if err == nil || processor.aborts.Load() != 1 || processor.badCleanupContext.Load() {
					t.Fatalf("cleanup not invoked safely: %v", err)
				}
				return
			}
			if strings.HasPrefix(scenario, "tamper-") {
				if err == nil {
					t.Fatal("authenticated but invalid envelope accepted")
				}
				return
			}
			if scenario != "bse" {
				if err == nil || processor.base.calls.Load() != 0 {
					t.Fatalf("mode mismatch reached allocation: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if result.BSEHeaderProtection != processor.hp || result.Body.BseProfile == nil {
				t.Fatal("HP delivery failed")
			}
			if processor.aborts.Load() != 0 {
				t.Fatal("successful answer rolled back")
			}
			if bytes.Contains(result.Answer.Wire, processor.hp[:]) {
				t.Fatal("plaintext HP in broker transcript")
			}
			if bytes.Equal(result.Body.AwgProfileHash, clientTemplate[:]) {
				t.Fatal("final hash replaced by template")
			}
			duplicate, err := responder.HandleSignal(context.Background(), broker, result.Offer.Wire)
			if err != nil || !bytes.Equal(duplicate, result.Answer.Wire) || processor.base.calls.Load() != 1 {
				t.Fatalf("duplicate reallocated or reencrypted: %v", err)
			}
		})
	}
}
