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

// Verification tests for the review of kubernetes-sigs/external-dns#7035.
// Not intended for upstream; fork CI only.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
	"sigs.k8s.io/external-dns/provider"
)

var reviewManaged = []string{endpoint.RecordTypeA, endpoint.RecordTypeAAAA, endpoint.RecordTypeCNAME}

const reviewLegacyTXT = `"heritage=external-dns,external-dns/owner=owner,external-dns/resource=ingress/default/web"`

// Claim: for an apex name, every affix configuration produces a TXT name outside the zone.
func TestReviewApexTXTNameIsOutsideZone(t *testing.T) {
	zones := provider.ZoneIDName{"zone": "example.org"}
	for _, tc := range []struct{ prefix, suffix string }{
		{"", ""},
		{"txt.", ""},
		{"%{record_type}-", ""},
		{"", "-txt"},
	} {
		reg, err := newRegistry(&apexZoneProvider{zones: zones, records: map[string]*endpoint.Endpoint{}},
			tc.prefix, tc.suffix, "owner", 0, "", reviewManaged, nil, false, nil, "")
		require.NoError(t, err)

		apexName, ok := reg.txtRecordName(endpoint.NewEndpoint("example.org", endpoint.RecordTypeA, "1.2.3.4"))
		require.True(t, ok)
		id, _ := zones.FindZone(apexName)
		t.Logf("prefix=%q suffix=%q apex TXT name=%q zone=%q", tc.prefix, tc.suffix, apexName, id)
		require.Empty(t, id, "apex TXT name %q should be outside the zone", apexName)

		wwwName, ok := reg.txtRecordName(endpoint.NewEndpoint("www.example.org", endpoint.RecordTypeA, "1.2.3.4"))
		require.True(t, ok)
		id, _ = zones.FindZone(wwwName)
		require.NotEmpty(t, id, "non-apex TXT name %q should be inside the zone", wwwName)
	}
}

// dropTXTProvider behaves like apexZoneProvider but silently discards TXT records
// whose names are in drop, even when they are inside the zone.
type dropTXTProvider struct {
	apexZoneProvider
	drop map[string]bool
}

func (p *dropTXTProvider) ApplyChanges(ctx context.Context, changes *plan.Changes) error {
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
	return p.apexZoneProvider.ApplyChanges(ctx, &plan.Changes{
		Create:    keep(changes.Create),
		UpdateOld: changes.UpdateOld,
		UpdateNew: keep(changes.UpdateNew),
		Delete:    changes.Delete,
	})
}

func reviewSync(t *testing.T, reg *TXTRegistry, desired []*endpoint.Endpoint) *plan.Changes {
	t.Helper()
	current, err := reg.Records(t.Context())
	require.NoError(t, err)
	changes := (&plan.Plan{
		Current:        current,
		Desired:        desired,
		Policies:       []plan.Policy{&plan.SyncPolicy{}},
		ManagedRecords: reviewManaged,
		OwnerID:        "owner",
	}).Calculate().Changes
	require.NoError(t, reg.ApplyChanges(t.Context(), changes))
	return changes
}

// Claim: the suppression is not limited to apex records. A non-apex record whose
// new-format TXT is discarded is retried once, then never again, with nothing logged.
func TestReviewNonApexMigrationIsAlsoSuppressed(t *testing.T) {
	p := &dropTXTProvider{
		apexZoneProvider: apexZoneProvider{
			zones:   provider.ZoneIDName{"zone": "example.org"},
			records: map[string]*endpoint.Endpoint{},
		},
		drop: map[string]bool{"a-www.example.org": true},
	}
	for _, ep := range []*endpoint.Endpoint{
		endpoint.NewEndpointWithTTL("www.example.org", endpoint.RecordTypeA, 300, "1.2.3.4"),
		endpoint.NewEndpointWithTTL("www.example.org", endpoint.RecordTypeTXT, 300, reviewLegacyTXT),
	} {
		p.records[apexZoneEndpointKey(ep)] = ep.DeepCopy()
	}
	reg, err := newRegistry(p, "", "", "owner", 0, "", reviewManaged, nil, false, nil, "")
	require.NoError(t, err)

	desired := []*endpoint.Endpoint{endpoint.NewEndpointWithTTL("www.example.org", endpoint.RecordTypeA, 300, "1.2.3.4")}
	updates := 0
	for range 3 {
		updates += len(reviewSync(t, reg, desired).UpdateNew)
	}
	t.Logf("non-apex forced migration updates over 3 syncs: %d", updates)
	require.Equal(t, 1, updates, "non-apex migration is also attempted only once")
	_, txtLanded := p.records["a-www.example.org/TXT/"]
	require.False(t, txtLanded, "the new-format TXT never landed, yet no further attempt is made")
}

// Claim: migrationTXTUpdates keeps keys for completed migrations and for deleted records.
func TestReviewMigrationSetIsNeverPruned(t *testing.T) {
	p := &apexZoneProvider{
		zones:   provider.ZoneIDName{"zone": "example.org"},
		records: map[string]*endpoint.Endpoint{},
	}
	for _, ep := range []*endpoint.Endpoint{
		endpoint.NewEndpointWithTTL("example.org", endpoint.RecordTypeA, 300, "1.2.3.4"),
		endpoint.NewEndpointWithTTL("example.org", endpoint.RecordTypeTXT, 300, reviewLegacyTXT),
		endpoint.NewEndpointWithTTL("www.example.org", endpoint.RecordTypeA, 300, "1.2.3.4"),
		endpoint.NewEndpointWithTTL("www.example.org", endpoint.RecordTypeTXT, 300, reviewLegacyTXT),
	} {
		p.records[apexZoneEndpointKey(ep)] = ep.DeepCopy()
	}
	reg, err := newRegistry(p, "", "", "owner", 0, "", reviewManaged, nil, false, nil, "")
	require.NoError(t, err)

	desired := []*endpoint.Endpoint{
		endpoint.NewEndpointWithTTL("example.org", endpoint.RecordTypeA, 300, "1.2.3.4"),
		endpoint.NewEndpointWithTTL("www.example.org", endpoint.RecordTypeA, 300, "1.2.3.4"),
	}
	reviewSync(t, reg, desired)

	wwwKey := recordKey{dnsName: "a-www.example.org"}
	_, wwwLanded := p.records["a-www.example.org/TXT/"]
	require.True(t, wwwLanded, "the www migration completed at the provider")
	require.True(t, reg.migrationTXTUpdates.Has(wwwKey), "key kept even though the migration completed")

	// Remove both records from the desired state; sync policy deletes them.
	changes := reviewSync(t, reg, nil)
	t.Logf("deleted %d endpoints; migration set size %d", len(changes.Delete), len(reg.migrationTXTUpdates))
	require.NotEmpty(t, changes.Delete)
	require.Len(t, reg.migrationTXTUpdates, 2, "keys remain after the records are deleted")
}
