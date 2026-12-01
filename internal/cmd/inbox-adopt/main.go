// inbox-adopt copies an AuthKit v1.50 inbox into a rebuilt account schema.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("inbox-adopt", flag.ContinueOnError)
	manifest := flags.String("manifest", "", "Trusted tenant and application mapping file")
	apply := flags.Bool("apply", false, "Commit the validated inbox copy")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *manifest == "" || flags.NArg() != 0 {
		return errors.New("provide -manifest and AUTHKIT_INBOX_ADOPT_DATABASE_URL")
	}
	file, err := os.Open(*manifest)
	if err != nil {
		return err
	}
	defer file.Close()
	var cfg configuration
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return err
	}
	if err := decoder.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return errors.New("manifest must contain one JSON object")
	}
	dsn := os.Getenv("AUTHKIT_INBOX_ADOPT_DATABASE_URL")
	if dsn == "" {
		return errors.New("AUTHKIT_INBOX_ADOPT_DATABASE_URL is required")
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return errors.New("could not parse the inbox adoption database URL")
	}
	defer pool.Close()
	report, err := adopt(ctx, pool, cfg, *apply)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(report)
}
