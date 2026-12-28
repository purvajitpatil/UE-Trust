// Package store implements the storage back ends.
package store

import (
	"context"
	"errors"
	"slices"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/purvajitpatil/ue-trust/nwdaf/internal/trust"
)

// Mongo keeps every event and assessment for a limited time, plus the newest
// assessment of each UE.
type Mongo struct {
	client                    *mongo.Client
	events, history, trustNow *mongo.Collection
}

func NewMongo(ctx context.Context, url, name string, retention time.Duration) (*Mongo, error) {
	client, err := mongo.Connect(options.Client().ApplyURI(url).SetServerSelectionTimeout(5 * time.Second))
	if err != nil {
		return nil, err
	}
	db := client.Database(name)
	m := &Mongo{client, db.Collection("events"), db.Collection("assessments"), db.Collection("trust")}
	for _, c := range []*mongo.Collection{m.events, m.history} {
		_, err := c.Indexes().CreateMany(ctx, []mongo.IndexModel{
			{Keys: bson.D{{Key: "supi", Value: 1}, {Key: "ts", Value: -1}}, Options: options.Index().SetUnique(c == m.history)},
			{Keys: bson.D{{Key: "stored", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(int32(retention.Seconds()))},
		})
		if err != nil {
			_ = client.Disconnect(ctx)
			return nil, err
		}
	}
	if _, err := m.events.Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "ts", Value: -1}}}); err != nil {
		_ = client.Disconnect(ctx)
		return nil, err
	}
	return m, nil
}

func (m *Mongo) Close(ctx context.Context) error { return m.client.Disconnect(ctx) }
func (m *Mongo) Ping(ctx context.Context) error  { return m.client.Ping(ctx, nil) }

func (m *Mongo) SaveEvents(ctx context.Context, events []trust.Event) error {
	type event struct {
		trust.Event `bson:",inline"`
		Stored      time.Time `bson:"stored"`
	}
	now, docs := time.Now(), make([]event, len(events))
	for i, e := range events {
		docs[i] = event{e, now}
	}
	_, err := m.events.InsertMany(ctx, docs)
	return err
}

func (m *Mongo) Events(ctx context.Context, supi string, from, to float64) ([]trust.Event, error) {
	cur, err := m.events.Find(ctx, bson.D{{Key: "supi", Value: supi},
		{Key: "ts", Value: bson.D{{Key: "$gt", Value: from}, {Key: "$lte", Value: to}}}},
		options.Find().SetSort(bson.D{{Key: "ts", Value: 1}}))
	if err != nil {
		return nil, err
	}
	out := []trust.Event{}
	return out, cur.All(ctx, &out)
}

func (m *Mongo) LastSeen(ctx context.Context, from float64) (map[string]float64, error) {
	cur, err := m.events.Aggregate(ctx, mongo.Pipeline{
		{{Key: "$match", Value: bson.D{{Key: "ts", Value: bson.D{{Key: "$gt", Value: from}}}}}},
		{{Key: "$group", Value: bson.D{{Key: "_id", Value: "$supi"},
			{Key: "ts", Value: bson.D{{Key: "$max", Value: "$ts"}}}}}}})
	if err != nil {
		return nil, err
	}
	var rows []struct {
		SUPI string  `bson:"_id"`
		TS   float64 `bson:"ts"`
	}
	if err := cur.All(ctx, &rows); err != nil {
		return nil, err
	}
	out := make(map[string]float64, len(rows))
	for _, r := range rows {
		out[r.SUPI] = r.TS
	}
	return out, nil
}

func (m *Mongo) History(ctx context.Context, supi string, n int) ([]trust.Assessment, error) {
	cur, err := m.history.Find(ctx, bson.D{{Key: "supi", Value: supi}},
		options.Find().SetSort(bson.D{{Key: "ts", Value: -1}}).SetLimit(int64(n)))
	if err != nil {
		return nil, err
	}
	out := []trust.Assessment{}
	if err := cur.All(ctx, &out); err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}

func (m *Mongo) Latest(ctx context.Context, supi string) (*trust.Assessment, error) {
	var a trust.Assessment
	err := m.trustNow.FindOne(ctx, bson.D{{Key: "_id", Value: supi}}).Decode(&a)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, nil
	}
	return &a, err
}

func (m *Mongo) Fleet(ctx context.Context) ([]trust.Assessment, error) {
	cur, err := m.trustNow.Find(ctx, bson.D{}, options.Find().SetSort(bson.D{{Key: "trust", Value: 1}}))
	if err != nil {
		return nil, err
	}
	out := []trust.Assessment{}
	return out, cur.All(ctx, &out)
}

// Save writes the current trust last.
func (m *Mongo) Save(ctx context.Context, a trust.Assessment) error {
	now := time.Now()
	upsert := options.Replace().SetUpsert(true)
	key := bson.D{{Key: "supi", Value: a.SUPI}, {Key: "ts", Value: a.TS}}
	type assessment struct {
		trust.Assessment `bson:",inline"`
		Stored           time.Time `bson:"stored"`
	}
	if _, err := m.history.ReplaceOne(ctx, key, assessment{a, now}, upsert); err != nil {
		return err
	}
	_, err := m.trustNow.ReplaceOne(ctx, bson.D{{Key: "_id", Value: a.SUPI}}, a, upsert)
	return err
}
