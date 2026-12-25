package server_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/vanguard-lint/vanguard-lend/internal/mongo/mongotest"
	"github.com/vanguard-lint/vanguard-lend/internal/server"
)

func TestDatabase(t *testing.T) {
	up := mongotest.Start(t, true)
	c, _ := start(t, newVault(t))
	ctx := t.Context()
	file := []byte(strings.ReplaceAll(`version: 1
databases:
  - {name: shop, type: mongodb, hosts: ["ADDR"], database: shopdb, username: reader, secret: SHOP_PW}
rules:
  - {name: orders, agents: [coder], database: shop, commands: [find], collections: [orders], effect: allow}
`, "ADDR", up.Addr))
	if err := c.ApplyRules(ctx, file); err == nil || !strings.Contains(err.Error(), "SHOP_PW") {
		t.Fatalf("rules without the password of a database: %v", err)
	}
	if err := c.SetSecret(ctx, "SHOP_PW", mongotest.Password); err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyRules(ctx, file); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteSecret(ctx, "SHOP_PW"); err == nil {
		t.Error("the password of a database in use was deleted")
	}
	for collection, want := range map[string]bool{"/orders": true, "/users": false} {
		got, err := c.TestRules(ctx, server.TestRequest{Agent: "coder", Method: "find", Scheme: "mongodb", Host: "shop", Path: collection})
		if err != nil || got.Allow != want {
			t.Errorf("test of %s = %+v, %v", collection, got, err)
		}
	}

	grant, err := c.StartSession(ctx, "coder", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(grant.Databases) != 1 || grant.Databases[0].Name != "shop" || len(grant.Secrets) != 0 {
		t.Fatalf("grant = %+v", grant)
	}
	if strings.Contains(grant.Databases[0].URL, mongotest.Password) {
		t.Error("the connection string holds the password")
	}
	db, err := mongo.Connect(options.Client().ApplyURI(grant.Databases[0].URL))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Disconnect(context.Background()) //nolint:errcheck // the test is over
	if err := db.Database("shopdb").Collection("orders").FindOne(ctx, bson.D{}).Err(); err != nil {
		t.Error(err)
	}
	rows, err := c.Audit(ctx, 1)
	if err != nil || len(rows) != 1 || rows[0].Scheme != "mongodb" || rows[0].Path != "/orders" || rows[0].Secret != "SHOP_PW" {
		t.Errorf("audit = %+v, %v", rows, err)
	}
}
