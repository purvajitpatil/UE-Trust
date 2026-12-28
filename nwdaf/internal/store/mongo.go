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

	"github.com/shivsom/ue-trust/nwdaf/internal/trust"
)

// Mongo keeps every window and assessment for a limited time, plus the newest
// assessment of each UE.
type Mongo struct {
	client                     *mongo.Client
	windows, history, trustNow *mongo.Collection
}

func NewMongo(ctx context.Context, url, name string, retention time.Duration) (*Mongo, error) {
	client, err := mongo.Connect(options.Client().ApplyURI(url).SetServerSelectionTimeout(5 * time.Second))
	if err != nil {
		return nil, err
	}
	db := client.Database(name)
	m := &Mongo{client, db.Collection("windows"), db.Collection("assessments"), db.Collection("trust")}
	for _, c := range []*mongo.Collection{m.windows, m.history} {
		_, err := c.Indexes().CreateMany(ctx, []mongo.IndexModel{
			{Keys: bson.D{{Key: "supi", Value: 1}, {Key: "ts", Value: -1}}, Options: options.Index().SetUnique(true)},
			{Keys: bson.D{{Key: "stored", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(int32(retention.Seconds()))},
		})
		if err != nil {
			_ = client.Disconnect(ctx)
			return nil, err
		}
	}
	return m, nil
}

func (m *Mongo) Close(ctx context.Context) error { return m.client.Disconnect(ctx) }
func (m *Mongo) Ping(ctx context.Context) error  { return m.client.Ping(ctx, nil) }

func newest[T any](ctx context.Context, c *mongo.Collection, supi string, n int) ([]T, error) {
	cur, err := c.Find(ctx, bson.D{{Key: "supi", Value: supi}},
		options.Find().SetSort(bson.D{{Key: "ts", Value: -1}}).SetLimit(int64(n)))
	if err != nil {
		return nil, err
	}
	out := []T{}
	if err := cur.All(ctx, &out); err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}

func (m *Mongo) Recent(ctx context.Context, supi string, n int) ([]trust.Window, error) {
	return newest[trust.Window](ctx, m.windows, supi, n)
}

func (m *Mongo) History(ctx context.Context, supi string, n int) ([]trust.Assessment, error) {
	return newest[trust.Assessment](ctx, m.history, supi, n)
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

// Save writes the current trust last. If it fails halfway, the same window can
// be sent again: the first two writes replace what is there.
func (m *Mongo) Save(ctx context.Context, w trust.Window, a trust.Assessment) error {
	now := time.Now()
	upsert := options.Replace().SetUpsert(true)
	key := bson.D{{Key: "supi", Value: w.SUPI}, {Key: "ts", Value: w.TS}}
	type window struct {
		trust.Window `bson:",inline"`
		Stored       time.Time `bson:"stored"`
	}
	type assessment struct {
		trust.Assessment `bson:",inline"`
		Stored           time.Time `bson:"stored"`
	}
	if _, err := m.windows.ReplaceOne(ctx, key, window{w, now}, upsert); err != nil {
		return err
	}
	if _, err := m.history.ReplaceOne(ctx, key, assessment{a, now}, upsert); err != nil {
		return err
	}
	_, err := m.trustNow.ReplaceOne(ctx, bson.D{{Key: "_id", Value: a.SUPI}}, a, upsert)
	return err
}
