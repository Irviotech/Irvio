// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package rendezvous

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"sort"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/Irviodotnet/Irvio/internal/exitselector"
	"github.com/Irviodotnet/Irvio/internal/protocol"
)

const (
	InitialCandidateTarget = 5
	MaxAcquisitionRPCs     = 4
	MaxRendezvousCache     = 32
	MaxCandidateRouteCache = MaxRendezvousCache * MaxCandidates
	DefaultRoundLifetime   = 20 * time.Second
)

type providerRound struct {
	country    string
	started    time.Time
	servers    []peer.ID
	rpcs       int
	candidates map[peer.ID]Candidate
	hops       map[peer.ID][]brokerHop
	partial    bool
	busy       bool
}

type providerRouteKey struct {
	peer  peer.ID
	epoch uint64
}

// CandidateProvider acquires five records, then up to ten within the same four-GET budget.
type CandidateProvider struct {
	local     peer.ID
	client    *Client
	servers   RendezvousServerProvider
	forwarder *VerifiedForwarder
	now       func() time.Time

	mu        sync.Mutex
	primary   map[string]peer.ID
	fallback  map[string][]peer.ID
	cache     []peer.ID
	rounds    map[string]*providerRound
	routes    map[providerRouteKey]Candidate
	hops      map[providerRouteKey][]brokerHop
	routeFIFO []providerRouteKey
	logger    *slog.Logger
}

func NewCandidateProvider(local peer.ID, client *Client, servers RendezvousServerProvider, forwarder *VerifiedForwarder) (*CandidateProvider, error) {
	if local == "" || local.Validate() != nil || client == nil || servers == nil || forwarder == nil {
		return nil, fmt.Errorf("%w: candidate provider dependencies", ErrInvalid)
	}
	return &CandidateProvider{
		local: local, client: client, servers: servers, forwarder: forwarder, now: time.Now,
		primary: make(map[string]peer.ID), fallback: make(map[string][]peer.ID),
		rounds: make(map[string]*providerRound), routes: make(map[providerRouteKey]Candidate),
		hops: make(map[providerRouteKey][]brokerHop),
	}, nil
}

// SetLogger adds bounded diagnostics without exposing signed descriptors or changing selection.
func (p *CandidateProvider) SetLogger(logger *slog.Logger) {
	p.mu.Lock()
	p.logger = logger
	p.mu.Unlock()
}

func (p *CandidateProvider) GetCandidates(ctx context.Context, request exitselector.CandidateRequest) (exitselector.CandidateBatch, error) {
	if ctx == nil || !validCountry(string(request.Country)) || request.Limit < 1 ||
		request.Limit > MaxCandidates || len(request.ExcludePeerIDs) > MaxExcludedPeers {
		return exitselector.CandidateBatch{}, ErrInvalid
	}
	country := string(request.Country)
	now := p.now().UTC()
	p.mu.Lock()
	round := p.rounds[country]
	if round == nil || now.Sub(round.started) >= DefaultRoundLifetime || round.rpcs >= MaxAcquisitionRPCs {
		p.mu.Unlock()
		servers, incomplete, err := p.selectServers(ctx, country)
		if err != nil {
			return exitselector.CandidateBatch{}, err
		}
		if len(servers) == 0 {
			return exitselector.CandidateBatch{Country: request.Country, GeneratedAt: now, Partial: true}, nil
		}
		p.mu.Lock()
		round = &providerRound{
			country: country, started: now, servers: servers, partial: incomplete,
			candidates: make(map[peer.ID]Candidate), hops: make(map[peer.ID][]brokerHop),
		}
		p.rounds[country] = round
	}
	if round.busy {
		p.mu.Unlock()
		return exitselector.CandidateBatch{}, ErrBusy
	}
	round.busy = true
	firstWave := round.rpcs == 0
	target := min(request.Limit, MaxCandidates)
	if firstWave {
		target = min(target, InitialCandidateTarget)
	}
	p.mu.Unlock()

	err := p.acquire(ctx, round, target, request.ExcludePeerIDs, firstWave)

	p.mu.Lock()
	round.busy = false
	if ctx.Err() != nil {
		p.mu.Unlock()
		return exitselector.CandidateBatch{}, ctx.Err()
	}
	batch := p.batchLocked(round, request, target, p.now().UTC())
	batch.Partial = round.partial || err != nil
	logger := p.logger
	acquired, rpcs, partial := len(round.candidates), round.rpcs, round.partial
	p.mu.Unlock()
	if logger != nil {
		logger.Info("RENDEZVOUS_CANDIDATE_BATCH",
			"country", country, "acquired", acquired, "usable", len(batch.Candidates),
			"rpcs", rpcs, "partial", partial, "error", err,
		)
	}
	if err != nil && len(batch.Candidates) == 0 {
		return exitselector.CandidateBatch{}, err
	}
	return batch, nil
}

func (p *CandidateProvider) acquire(ctx context.Context, round *providerRound, target int, excluded []peer.ID, firstWave bool) error {
	if target < 1 {
		return nil
	}
	var failures []error
	startRPCs := p.roundRPCs(round)
	if firstWave {
		var requests []candidateRPC
		for _, server := range round.servers[:min(2, len(round.servers))] {
			requests = append(requests, candidateRPC{server, target})
		}
		failures = append(failures, p.queryWave(ctx, round, requests, excluded, target)...)
		// Consult unqueried ingress peers before settling for an incomplete first wave.
		if size := p.roundSize(round, excluded); size >= target || (size > 0 && len(requests) == len(round.servers)) {
			return nil
		}
	}
	for p.roundSize(round, excluded) < target && p.roundRPCs(round) < MaxAcquisitionRPCs && p.roundRPCs(round)-startRPCs < len(round.servers) {
		index := p.roundRPCs(round) % len(round.servers)
		remaining := min(MaxCandidates-p.roundCandidateCount(round), target-p.roundSize(round, excluded))
		if remaining < 1 {
			break
		}
		currentExcluded := p.roundExclusions(round, excluded)
		failures = append(failures, p.queryWave(ctx, round, []candidateRPC{{round.servers[index], remaining}}, currentExcluded, remaining)...)
		if firstWave && p.roundRPCs(round) >= len(round.servers) && p.roundSize(round, excluded) > 0 {
			break
		}
	}
	if len(failures) > 0 && len(failures) == p.roundRPCs(round)-startRPCs && p.roundSize(round, excluded) == 0 {
		return errors.Join(failures...)
	}
	return nil
}

type candidateRPC struct {
	server peer.ID
	limit  int
}

const candidateMergeGrace = 75 * time.Millisecond

func (p *CandidateProvider) queryWave(ctx context.Context, round *providerRound, requests []candidateRPC, excluded []peer.ID, target int) []error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		server     peer.ID
		candidates []Candidate
		partial    bool
		err        error
	}
	results := make(chan result, len(requests))
	pending := 0
	for _, request := range requests {
		if request.limit < 1 || p.roundRPCs(round) >= MaxAcquisitionRPCs {
			continue
		}
		p.mu.Lock()
		round.rpcs++
		p.mu.Unlock()
		pending++
		go func(server peer.ID, limit int) {
			// Buffered results allow cancellation without a blocked sender.
			values, partial, err := p.client.GetCandidates(ctx, server, round.country, limit, truncatePeers(excluded, MaxExcludedPeers))
			results <- result{server: server, candidates: values, partial: partial, err: err}
		}(request.server, request.limit)
	}
	var failures []error
	var grace <-chan time.Time
	for ; pending > 0; pending-- {
		var result result
		select {
		case <-ctx.Done():
			p.mu.Lock()
			round.partial = true
			p.mu.Unlock()
			return append(failures, ctx.Err())
		case <-grace:
			return failures
		case result = <-results:
		}
		if ctx.Err() != nil {
			return append(failures, ctx.Err())
		}
		if result.err != nil {
			reportServerFailure(p.servers, result.server, result.err)
			failures = append(failures, result.err)
			p.mu.Lock()
			round.partial = true
			if errors.Is(result.err, ErrBusy) || errors.Is(result.err, ErrRateLimited) {
				p.mu.Unlock()
				continue
			}
			kept := p.cache[:0]
			for _, id := range p.cache {
				if id != result.server {
					kept = append(kept, id)
				}
			}
			p.cache = kept
			p.mu.Unlock()
			continue
		}
		p.mu.Lock()
		round.partial = round.partial || result.partial
		for _, candidate := range result.candidates {
			if _, exists := round.candidates[candidate.Descriptor.Subject]; !exists && len(round.candidates) >= MaxCandidates {
				round.partial = true
				continue
			}
			current, exists := round.candidates[candidate.Descriptor.Subject]
			if exists {
				comparison := candidate.Descriptor.Version.Compare(current.Descriptor.Version)
				merged, err := MergeCandidates(current, candidate)
				if err != nil {
					round.partial = true
					continue
				}
				round.candidates[candidate.Descriptor.Subject] = merged[0]
				if comparison > 0 {
					round.hops[candidate.Descriptor.Subject] = nil
				}
				if comparison >= 0 {
					round.hops[candidate.Descriptor.Subject] = appendBrokerHops(
						round.hops[candidate.Descriptor.Subject], result.server, candidate,
					)
				}
				continue
			}
			round.candidates[candidate.Descriptor.Subject] = cloneCandidate(candidate)
			round.hops[candidate.Descriptor.Subject] = appendBrokerHops(nil, result.server, candidate)
		}
		p.mu.Unlock()
		if pending > 1 && grace == nil && p.roundSize(round, excluded) >= target {
			grace = time.After(candidateMergeGrace)
		}
	}
	return failures
}

func (p *CandidateProvider) selectServers(ctx context.Context, country string) ([]peer.ID, bool, error) {
	discovered, err := p.servers.Servers(ctx, country, MaxRendezvousCache)
	if ctx.Err() != nil {
		return nil, true, ctx.Err()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	eligible := make([]peer.ID, 0, len(discovered)+len(p.cache))
	seen := map[peer.ID]struct{}{p.local: {}}
	for _, id := range append(append([]peer.ID(nil), discovered...), p.cache...) {
		if id == "" || id.Validate() != nil {
			continue
		}
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		eligible = append(eligible, id)
	}
	if len(eligible) == 0 {
		return nil, true, err
	}
	for _, id := range discovered {
		if id != p.local {
			p.rememberServerLocked(id)
		}
	}
	primary := p.primary[country]
	if !containsPeer(eligible, primary) {
		shufflePeers(eligible)
		primary = eligible[0]
		p.primary[country] = primary
	}
	ordered := []peer.ID{primary}
	rest := make([]peer.ID, 0, len(eligible)-1)
	for _, id := range eligible {
		if id != primary {
			rest = append(rest, id)
		}
	}
	shufflePeers(rest)
	ordered = append(ordered, rest...)
	p.fallback[country] = append([]peer.ID(nil), ordered[1:min(len(ordered), 3)]...)
	return ordered[:min(len(ordered), 3)], err != nil || len(discovered) == 0, nil
}

func (p *CandidateProvider) batchLocked(round *providerRound, request exitselector.CandidateRequest, target int, now time.Time) exitselector.CandidateBatch {
	excluded := make(map[peer.ID]struct{}, len(request.ExcludePeerIDs)+1)
	excluded[p.local] = struct{}{}
	for _, id := range request.ExcludePeerIDs {
		excluded[id] = struct{}{}
	}
	var rejected []peer.ID
	values := make([]exitselector.Candidate, 0, len(round.candidates))
	for id, candidate := range round.candidates {
		if _, skip := excluded[id]; skip {
			continue
		}
		converted, ok := p.convertCandidateLocked(round, candidate, now)
		if !ok {
			rejected = append(rejected, id)
			continue
		}
		values = append(values, converted)
	}
	shuffleExitCandidates(values)
	if len(values) > target {
		values = values[:target]
	}
	return exitselector.CandidateBatch{
		Country: request.Country, AvailablePeerCount: len(values),
		GeneratedAt: now, Candidates: values, RejectedPeerIDs: rejected,
	}
}

func (p *CandidateProvider) convertCandidateLocked(round *providerRound, candidate Candidate, now time.Time) (exitselector.Candidate, bool) {
	candidate, hops, expires, ok := selectableRoutes(round, candidate, now)
	if !ok {
		return exitselector.Candidate{}, false
	}
	announcement := candidate.Descriptor.Announcement
	country := round.country
	epoch := descriptorEpoch(candidate.Descriptor)
	key := providerRouteKey{peer: candidate.Descriptor.Subject, epoch: epoch}
	if err := p.forwarder.Remember(candidate); err != nil {
		return exitselector.Candidate{}, false
	}
	p.rememberCandidateRouteLocked(key, candidate, hops)
	return exitselector.Candidate{
		PeerID: candidate.Descriptor.Subject, Country: country,
		ProtocolVersion: announcement.ProtocolVersion, Capabilities: announcement.Capabilities,
		Accepting: announcement.AcceptingNewSessions, Uptime: exitselector.UptimeNew,
		NetworkEpoch: epoch, GeneratedAt: now, ExpiresAt: expires,
		Transport:    exitselector.CandidateTransportBrokered,
		DescriptorID: candidate.Descriptor.ID, DescriptorIncarnation: candidate.Descriptor.Version.Incarnation,
		DescriptorSequence: candidate.Descriptor.Version.Sequence, SignalingRouteEpoch: signalingRouteEpoch(hops),
	}, true
}

func selectableRoutes(round *providerRound, candidate Candidate, now time.Time) (Candidate, []brokerHop, time.Time, bool) {
	if candidate.Descriptor.Announcement == nil {
		return Candidate{}, nil, time.Time{}, false
	}
	candidate, err := freshPublicRoutes(candidate, now)
	if err != nil {
		return Candidate{}, nil, time.Time{}, false
	}
	announcement := candidate.Descriptor.Announcement
	country, state := candidate.CountryStatus()
	if state != CountryObserved || !announcement.AcceptingNewSessions ||
		announcement.ProtocolVersion != protocol.ProtocolVersion || !hasSessionFeature(announcement.SessionFeatures, "session-establish-v1") ||
		!hasSessionFeature(announcement.SessionFeatures, "session-control-v1") {
		return Candidate{}, nil, time.Time{}, false
	}
	if country != round.country {
		return Candidate{}, nil, time.Time{}, false
	}
	var hops []brokerHop
	var latest time.Time
	for _, hop := range round.hops[candidate.Descriptor.Subject] {
		r, ok := candidateReceipt(candidate, hop.owner)
		if !ok || !r.Receipt.Country.Satisfies(country) || !hop.receipt.Receipt.ExpiresAt.After(now) || !brokerHopMatchesDescriptor(candidate.Descriptor, hop) {
			continue
		}
		hops = append(hops, hop)
		if until := hop.receipt.Receipt.ExpiresAt; until.After(latest) {
			latest = until
		}
	}
	if len(hops) == 0 {
		return Candidate{}, nil, time.Time{}, false
	}
	expires := time.Unix(announcement.ExpiresAtUnix, 0).UTC()
	if latest.Before(expires) {
		expires = latest
	}
	return candidate, hops, expires, true
}

func (p *CandidateProvider) Resolve(candidate exitselector.Candidate) (Candidate, error) {
	if candidate.Transport != exitselector.CandidateTransportBrokered || candidate.PeerID == "" {
		return Candidate{}, ErrInvalid
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	value, exists := p.routes[providerRouteKey{peer: candidate.PeerID, epoch: candidate.NetworkEpoch}]
	hops := p.hops[providerRouteKey{peer: candidate.PeerID, epoch: candidate.NetworkEpoch}]
	if !exists || value.Descriptor.ID != candidate.DescriptorID ||
		value.Descriptor.Version.Incarnation != candidate.DescriptorIncarnation ||
		value.Descriptor.Version.Sequence != candidate.DescriptorSequence ||
		candidate.SignalingRouteEpoch == 0 || signalingRouteEpoch(hops) != candidate.SignalingRouteEpoch {
		return Candidate{}, ErrStale
	}
	return cloneCandidate(value), nil
}

func (p *CandidateProvider) BrokerCarrier(candidate exitselector.Candidate) (*BrokerCarrier, error) {
	resolved, err := p.Resolve(candidate)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	hops := cloneBrokerHops(p.hops[providerRouteKey{peer: candidate.PeerID, epoch: candidate.NetworkEpoch}])
	logger := p.logger
	p.mu.Unlock()
	if len(hops) == 0 {
		return nil, ErrRouteFailed
	}
	carrier, err := newBrokerCarrier(p.client, resolved, hops)
	if err != nil {
		return nil, err
	}
	carrier.logger = logger
	return carrier, nil
}

func appendBrokerHops(current []brokerHop, ingress peer.ID, candidate Candidate) []brokerHop {
	for _, owner := range candidate.Routes {
		receipt, exists := candidateReceipt(candidate, owner)
		if !exists {
			continue
		}
		duplicate := false
		for i, hop := range current {
			if hop.ingress == ingress && hop.owner.ServerPeer == owner.ServerPeer &&
				hop.owner.ServerIncarnation == owner.ServerIncarnation && hop.owner.RegistrationID == owner.RegistrationID {
				if receipt.Receipt.Sequence > hop.receipt.Receipt.Sequence {
					current[i] = brokerHop{ingress: ingress, owner: cloneOwnerRoute(owner), receipt: cloneSignedReceipt(receipt)}
				}
				duplicate = true
				break
			}
		}
		if !duplicate {
			hop := brokerHop{ingress: ingress, owner: cloneOwnerRoute(owner), receipt: cloneSignedReceipt(receipt)}
			if len(current) < MaxOwnerRoutes {
				current = append(current, hop)
				continue
			}
			if !containsIngress(current, ingress) {
				for index := len(current) - 1; index >= 0; index-- {
					if ingressCount(current, current[index].ingress) > 1 {
						current[index] = hop
						break
					}
				}
			}
		}
	}
	return current
}

func cloneBrokerHops(values []brokerHop) []brokerHop {
	result := make([]brokerHop, 0, min(len(values), MaxOwnerRoutes))
	for _, value := range values[:min(len(values), MaxOwnerRoutes)] {
		result = append(result, cloneBrokerHop(value))
	}
	return result
}

func containsIngress(values []brokerHop, ingress peer.ID) bool {
	return ingressCount(values, ingress) != 0
}

func ingressCount(values []brokerHop, ingress peer.ID) int {
	count := 0
	for _, value := range values {
		if value.ingress == ingress {
			count++
		}
	}
	return count
}

func (p *CandidateProvider) rememberCandidateRouteLocked(key providerRouteKey, candidate Candidate, hops []brokerHop) {
	if _, exists := p.routes[key]; !exists {
		if len(p.routeFIFO) == MaxCandidateRouteCache {
			oldest := p.routeFIFO[0]
			copy(p.routeFIFO, p.routeFIFO[1:])
			p.routeFIFO = p.routeFIFO[:len(p.routeFIFO)-1]
			delete(p.routes, oldest)
			delete(p.hops, oldest)
		}
		p.routeFIFO = append(p.routeFIFO, key)
	}
	p.routes[key] = cloneCandidate(candidate)
	p.hops[key] = cloneBrokerHops(hops)
}

// MetadataProbe validates freshness without inventing NAT Exit RTT; READY still gates connection.
type MetadataProbe struct {
	Provider interface {
		Resolve(exitselector.Candidate) (Candidate, error)
	}
	Now    func() time.Time
	Logger *slog.Logger
}

func (p MetadataProbe) Probe(_ context.Context, candidate exitselector.Candidate) (exitselector.ProbeResult, error) {
	if p.Provider == nil {
		return exitselector.ProbeResult{}, ErrInvalid
	}
	now := time.Now().UTC()
	if p.Now != nil {
		now = p.Now().UTC()
	}
	if _, err := p.Provider.Resolve(candidate); err != nil || !candidate.ExpiresAt.After(now) ||
		now.Sub(candidate.GeneratedAt) > 15*time.Second {
		if p.Logger != nil {
			p.Logger.Warn("RENDEZVOUS_METADATA_PROBE_FAILED", "peer_id", candidate.PeerID, "reason", errors.Join(err, ErrStale))
		}
		if err != nil {
			return exitselector.ProbeResult{}, err
		}
		return exitselector.ProbeResult{}, ErrStale
	}
	if p.Logger != nil {
		p.Logger.Info("RENDEZVOUS_METADATA_PROBE_SUCCEEDED", "peer_id", candidate.PeerID, "network_epoch", candidate.NetworkEpoch)
	}
	return exitselector.ProbeResult{
		Reachable: true, ObservedAt: now, NetworkEpoch: candidate.NetworkEpoch,
		Kind: exitselector.ProbeBrokerMetadata,
	}, nil
}

func descriptorEpoch(descriptor Descriptor) uint64 {
	if descriptor.Announcement == nil {
		return 0
	}
	return protocol.NetworkPathEpoch(descriptor.Announcement.SessionEpoch, descriptor.Announcement.Libp2PAddrs)
}

func signalingRouteEpoch(hops []brokerHop) uint64 {
	keys := make([]string, 0, len(hops))
	for _, hop := range hops {
		addresses := append([]string(nil), hop.owner.ControlAddresses...)
		sort.Strings(addresses)
		keys = append(keys, hop.ingress.String()+"/"+
			ownerKey(hop.owner.ServerPeer, hop.owner.ServerIncarnation, hop.owner.RegistrationID)+"/"+
			fmt.Sprint(hop.receipt.Receipt.Sequence)+"/"+fmt.Sprint(addresses))
	}
	sort.Strings(keys)
	hash := sha256.New()
	for _, key := range keys {
		hash.Write([]byte(key))
		hash.Write([]byte{0})
	}
	sum := hash.Sum(nil)
	epoch := binary.BigEndian.Uint64(sum[:8])
	if epoch == 0 {
		return 1
	}
	return epoch
}

func hasSessionFeature(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func (p *CandidateProvider) roundRPCs(round *providerRound) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return round.rpcs
}

func (p *CandidateProvider) roundCandidateCount(round *providerRound) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(round.candidates)
}

func (p *CandidateProvider) roundSize(round *providerRound, excluded []peer.ID) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	blocked := make(map[peer.ID]struct{}, len(excluded))
	for _, id := range excluded {
		blocked[id] = struct{}{}
	}
	count := 0
	now := p.now()
	for id, c := range round.candidates {
		if _, skip := blocked[id]; skip || id == p.local {
			continue
		}
		if _, _, _, ok := selectableRoutes(round, c, now); ok {
			count++
		}
	}
	return count
}

func (p *CandidateProvider) roundExclusions(round *providerRound, excluded []peer.ID) []peer.ID {
	p.mu.Lock()
	defer p.mu.Unlock()
	result := append([]peer.ID(nil), excluded...)
	for id := range round.candidates {
		result = append(result, id)
	}
	return truncatePeers(result, MaxExcludedPeers)
}

func (p *CandidateProvider) rememberServerLocked(id peer.ID) {
	if containsPeer(p.cache, id) {
		return
	}
	if len(p.cache) >= MaxRendezvousCache {
		copy(p.cache, p.cache[1:])
		p.cache[len(p.cache)-1] = id
		return
	}
	p.cache = append(p.cache, id)
}

func truncatePeers(values []peer.ID, limit int) []peer.ID {
	result := make([]peer.ID, 0, min(limit, len(values)))
	seen := make(map[peer.ID]struct{}, len(values))
	for _, id := range values {
		if id == "" {
			continue
		}
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		result = append(result, id)
		if len(result) == limit {
			break
		}
	}
	return result
}

func containsPeer(values []peer.ID, expected peer.ID) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func shufflePeers(values []peer.ID) {
	for index := len(values) - 1; index > 0; index-- {
		value, err := rand.Int(rand.Reader, big.NewInt(int64(index+1)))
		if err != nil {
			return
		}
		other := int(value.Int64())
		values[index], values[other] = values[other], values[index]
	}
}

func shuffleExitCandidates(values []exitselector.Candidate) {
	for index := len(values) - 1; index > 0; index-- {
		value, err := rand.Int(rand.Reader, big.NewInt(int64(index+1)))
		if err != nil {
			return
		}
		other := int(value.Int64())
		values[index], values[other] = values[other], values[index]
	}
}

var _ exitselector.CandidateProvider = (*CandidateProvider)(nil)
var _ exitselector.CandidateProbe = MetadataProbe{}
