/*
Copyright 2026 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package txt

// Verification tests for the follow-up review of kubernetes-sigs/external-dns#7035
// (commit ddbef64). Not intended for upstream; fork CI only.

import (
	"context"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
	loghook "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"

	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
	"sigs.k8s.io/external-dns/provider"
)

var v2Managed = []string{endpoint.RecordTypeA, endpoint.RecordTypeAAAA, endpoint.RecordTypeCNAME}

const v2LegacyTXT = `"heritage=external-dns,external-dns/owner=owner,external-dns/resource=ingress/default/web"`

// v2ZoneProvider only returns and applies records inside its hosted zone, so a
// TXT generated outside the zone (the apex case) is silently dropped.
type v2ZoneProvider struct {
	provider.BaseProvider
	zones   provider.ZoneIDName
	records map[string]*endpoint.Endpoint
}

func v2Key(ep *endpoint.Endpoint) string {
	return ep.DNSName + "/" + ep.RecordType + "/" + ep.SetIdentifier
}

func (p *v2ZoneProvider) inZone(ep *endpoint.Endpoint) bool {
	zoneID, _ := p.zones.FindZone(ep.DNSName)
	return zoneID != ""
}

func (p *v2ZoneProvider) Records(context.Context) ([]*endpoint.Endpoint, error) {
	var records []*endpoint.Endpoint
	for _, ep := range p.records {
		if !p.inZone(ep) {
			continue
		}
		record := ep.DeepCopy()
		record.Labels = nil
		record.ProviderSpecific = nil
		records = append(records, record)
	}
	return records, nil
}

func (p *v2ZoneProvider) ApplyChanges(_ context.Context, changes *plan.Changes) error {
	for _, ep := range append(changes.Delete, changes.UpdateOld...) {
		if p.inZone(ep) {
			delete(p.records, v2Key(ep))
		}
	}
	for _, ep := range append(changes.Create, changes.UpdateNew...) {
		if p.inZone(ep) {
			p.records[v2Key(ep)] = ep.DeepCopy()
		}
	}
	return nil
}

func v2Provider(eps ...*endpoint.Endpoint) *v2ZoneProvider {
	p := &v2ZoneProvider{
		zones:   provider.ZoneIDName{"zone": "example.org"},
		records: map[string]*endpoint.Endpoint{},
	}
	for _, ep := range eps {
		p.records[v2Key(ep)] = ep.DeepCopy()
	}
	return p
}

// v2DropTXTProvider accepts every change but silently discards TXT records
// whose names are in drop, even when they are inside the zone.
type v2DropTXTProvider struct {
	v2ZoneProvider
	drop map[string]bool
}

func (p *v2DropTXTProvider) ApplyChanges(ctx context.Context, changes *plan.Changes) error {
	keep := func(eps []*endpoint.Endpoint) []*endpoint.Endpoint {
		var out []*endpoint.Endpoint
		for _, ep := range eps {
			if ep.RecordType == endpoint.RecordTypeTXT && p.drop[ep.DNSName] {
				continue
			}
			out = append(out, ep)
		}
		return out
	}
	return p.v2ZoneProvider.ApplyChanges(ctx, &plan.Changes{
		Create:    keep(changes.Create),
		UpdateOld: changes.UpdateOld,
		UpdateNew: keep(changes.UpdateNew),
		Delete:    changes.Delete,
	})
}

func v2Sync(t *testing.T, reg *TXTRegistry, desired []*endpoint.Endpoint) *plan.Changes {
	t.Helper()
	current, err := reg.Records(t.Context())
	require.NoError(t, err)
	changes := (&plan.Plan{
		Current:        current,
		Desired:        desired,
		Policies:       []plan.Policy{&plan.SyncPolicy{}},
		ManagedRecords: v2Managed,
		OwnerID:        "owner",
	}).Calculate().Changes
	require.NoError(t, reg.ApplyChanges(t.Context(), changes))
	return changes
}

func v2CaptureMigrationWarnings(t *testing.T) func() []string {
	t.Helper()
	logger := log.StandardLogger()
	previousHooks := logger.ReplaceHooks(make(log.LevelHooks))
	previousLevel := logger.GetLevel()
	t.Cleanup(func() {
		logger.ReplaceHooks(previousHooks)
		logger.SetLevel(previousLevel)
	})
	logger.SetLevel(log.WarnLevel)
	hook := loghook.NewGlobal()
	return func() []string {
		var out []string
		for _, entry := range hook.AllEntries() {
			if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "Suppressing retry of legacy TXT migration") {
				out = append(out, entry.Message)
			}
		}
		return out
	}
}

// Review point 1: a non-apex migration whose TXT is discarded is still suppressed,
// but it is no longer silent; the warning is logged exactly once.
func TestReviewV2NonApexSuppressionIsLoggedOnce(t *testing.T) {
	warnings := v2CaptureMigrationWarnings(t)
	p := &v2DropTXTProvider{
		v2ZoneProvider: *v2Provider(
			endpoint.NewEndpointWithTTL("www.example.org", endpoint.RecordTypeA, 300, "1.2.3.4"),
			endpoint.NewEndpointWithTTL("www.example.org", endpoint.RecordTypeTXT, 300, v2LegacyTXT),
		),
		drop: map[string]bool{"a-www.example.org": true},
	}
	reg, err := newRegistry(p, "", "", "owner", 0, "", v2Managed, nil, false, nil, "")
	require.NoError(t, err)

	desired := []*endpoint.Endpoint{endpoint.NewEndpointWithTTL("www.example.org", endpoint.RecordTypeA, 300, "1.2.3.4")}
	updates := 0
	for range 4 {
		updates += len(v2Sync(t, reg, desired).UpdateNew)
	}
	require.Equal(t, 1, updates, "the discarded migration is attempted once")
	got := warnings()
	t.Logf("warnings: %q", got)
	require.Len(t, got, 1)
	require.Contains(t, got[0], `"a-www.example.org"`)
}

// Review point 2: the migration set is pruned when the record is deleted.
func TestReviewV2SetIsPrunedAfterRecordDeletion(t *testing.T) {
	v2CaptureMigrationWarnings(t)
	p := v2Provider(
		endpoint.NewEndpointWithTTL("example.org", endpoint.RecordTypeA, 300, "1.2.3.4"),
		endpoint.NewEndpointWithTTL("example.org", endpoint.RecordTypeTXT, 300, v2LegacyTXT),
	)
	reg, err := newRegistry(p, "", "", "owner", 0, "", v2Managed, nil, false, nil, "")
	require.NoError(t, err)

	desired := []*endpoint.Endpoint{endpoint.NewEndpointWithTTL("example.org", endpoint.RecordTypeA, 300, "1.2.3.4")}
	v2Sync(t, reg, desired)
	v2Sync(t, reg, desired)
	apexKey := recordKey{dnsName: "a-example.org"}
	require.True(t, reg.migrationTXTUpdates.Has(apexKey), "key kept while the apex TXT is still missing")
	require.True(t, reg.migrationTXTWarned.Has(apexKey))

	changes := v2Sync(t, reg, nil)
	require.NotEmpty(t, changes.Delete)
	_, err = reg.Records(t.Context())
	require.NoError(t, err)
	t.Logf("after deletion: updates=%d warned=%d", len(reg.migrationTXTUpdates), len(reg.migrationTXTWarned))
	require.Empty(t, reg.migrationTXTUpdates, "key removed once the record is gone")
	require.Empty(t, reg.migrationTXTWarned)
}

// Sun-Wukhan's point 2: a completed migration whose TXT later disappears is attempted
// again on the next sync instead of staying suppressed until restart.
func TestReviewV2CompletedMigrationIsRetriedAfterTXTRemoved(t *testing.T) {
	v2CaptureMigrationWarnings(t)
	p := v2Provider(
		endpoint.NewEndpointWithTTL("www.example.org", endpoint.RecordTypeA, 300, "1.2.3.4"),
		endpoint.NewEndpointWithTTL("www.example.org", endpoint.RecordTypeTXT, 300, v2LegacyTXT),
	)
	reg, err := newRegistry(p, "", "", "owner", 0, "", v2Managed, nil, false, nil, "")
	require.NoError(t, err)

	desired := []*endpoint.Endpoint{endpoint.NewEndpointWithTTL("www.example.org", endpoint.RecordTypeA, 300, "1.2.3.4")}
	require.Len(t, v2Sync(t, reg, desired).UpdateNew, 1)
	txtKey := v2Key(endpoint.NewEndpoint("a-www.example.org", endpoint.RecordTypeTXT))
	require.Contains(t, p.records, txtKey)
	require.False(t, v2Sync(t, reg, desired).HasChanges())

	delete(p.records, txtKey)
	changes := v2Sync(t, reg, desired)
	require.Len(t, changes.UpdateNew, 1, "the migration is attempted again once the TXT disappears")
	require.Contains(t, p.records, txtKey)
}
