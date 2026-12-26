// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/packet-boats/catboatctl/internal/client"
)

// Backups of the control plane: the key pair they are encrypted for, made
// here so that the private key never reaches the server, the public keys the
// installation uses, the storage they go to on a schedule, and how they went.

// envBackupSecret holds the storage's secret access key when no file does.
const envBackupSecret = "CATBOAT_BACKUP_SECRET_ACCESS_KEY"

// privateKeyMark is in every age private key.
const privateKeyMark = "AGE-SECRET-KEY-"

func init() {
	const settings = "[--endpoint URL] [--region R] [--bucket B] [--prefix FOLDER] [--addressing auto|path|virtual] [--access-key-id ID] [--secret-file FILE] [--every 24h] [--keep N|all]"
	register("backup keygen", "--out FILE: make the key pair backups are encrypted for, on this computer; prints the public key, and nobody can open the backups without FILE", cmdBackupKeygen)
	register("backup recipients list", "the public keys backups are encrypted for (platform_admin)", cmdBackupRecipientList)
	register("backup recipients add", "--name NAME PUBLIC-KEY [--totp CODE]: encrypt backups made from now on for this key too; needs a fresh one-time code (platform_admin)", cmdBackupRecipientAdd)
	register("backup recipients remove", "KEY: stop encrypting new backups for a key, by name, ID or public key; earlier backups still need its private key (platform_admin)", cmdBackupRecipientRemove)
	register("backup targets list", "the storage backups go to, and how the last ones went (platform_admin)", cmdBackupTargetList)
	register("backup targets add", "--name NAME "+strings.NewReplacer("[--endpoint URL]", "--endpoint URL", "[--bucket B]", "--bucket B", "[--access-key-id ID]", "--access-key-id ID").Replace(settings)+
		" [--off] [--totp CODE]: back up to an S3-compatible storage on a schedule; the secret access key comes from the file, $"+envBackupSecret+" or a prompt (platform_admin)", cmdBackupTargetAdd)
	register("backup targets set", "TARGET [--name NAME] "+settings+" [--on|--off] [--totp CODE]: change a target; what is not given stays (platform_admin)", cmdBackupTargetSet)
	register("backup targets test", "TARGET "+settings+": write, check, list and delete a small object with a target's settings, or with ones not saved yet; exits 1 when a needed step fails (platform_admin)", cmdBackupTargetTest)
	register("backup targets remove", "TARGET: make no more backups to a target; the ones in its storage stay (platform_admin)", cmdBackupTargetRemove)
	register("backup run", "[TARGET] [--wait]: back up now, to one target or to all that are on; --wait exits 1 when one fails (platform_admin)", cmdBackupRun)
	register("backup list", "[--target TARGET] [--state S,...] [--limit N]: backups to the targets, newest first, and the keys each was made for (platform_admin)", cmdBackupList)
}

// ---- keys ----

func cmdBackupKeygen(_ context.Context, args []string) error {
	fs := flags("backup keygen")
	out := fs.String("out", "", "file to write the private key to; it must not exist")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *out == "" || len(pos) > 0 {
		return errors.New("usage: catboatctl backup keygen --out FILE")
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return err
	}
	pub := id.Recipient().String()
	if err := writeKeyFile(*out, fmt.Sprintf("# created: %s\n# public key: %s\n%s\n", time.Now().Format(time.RFC3339), pub, id)); err != nil {
		return err
	}
	if output == "json" {
		return printJSON(map[string]string{"public_key": pub, "file": *out})
	}
	fmt.Printf("public key: %s\n", pub)
	fmt.Fprintf(os.Stderr, "\nThe private key is in %s. Without it nobody can open the backups, not even Packet Boats, so keep\n"+
		"two copies away from the control plane's server, such as in a password manager and on a drive you store offline.\n"+
		"It opens every backup made for it, so show it to nobody.\n\n"+
		"Next: catboatctl backup recipients add --name NAME %s\n", *out, pub)
	return nil
}

// writeKeyFile makes a file that only this user can read, and never
// replaces one.
func writeKeyFile(path, content string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists already; it may hold a key that backups need, so choose another name", path)
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func backupRecipients(ctx context.Context, c *client.Client) ([]client.BackupRecipient, error) {
	rs, err := decode[items[client.BackupRecipient]](c.ListBackupRecipients(ctx))
	return rs.Items, err
}

func printRecipients(rs []client.BackupRecipient) {
	tw := table()
	fmt.Fprintln(tw, "NAME\tPUBLIC KEY\tADDED\tID")
	for _, r := range rs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Name, shortKey(r.PublicKey), r.CreatedAt.Local().Format("2006-01-02"), r.Id)
	}
	tw.Flush()
}

// shortKey is a public key for people to read: an age1pq1 key has about
// 2,000 characters, and is cut to its start and end. JSON has it whole.
func shortKey(k string) string {
	if len(k) <= 80 {
		return k
	}
	return k[:12] + "…" + k[len(k)-6:]
}

func cmdBackupRecipientList(ctx context.Context, args []string) error {
	if _, err := parse(flags("backup recipients list"), args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	rs, err := decode[items[client.BackupRecipient]](c.ListBackupRecipients(ctx))
	if err != nil || output == "json" {
		return orJSON(rs, err)
	}
	if len(rs.Items) == 0 {
		fmt.Println("no keys: backups are not encrypted, and none go off-site. catboatctl backup keygen makes one")
		return nil
	}
	printRecipients(rs.Items)
	return nil
}

func cmdBackupRecipientAdd(ctx context.Context, args []string) error {
	fs := flags("backup recipients add")
	name := fs.String("name", "", "what you call the key, such as where its private key is kept")
	totp := totpFlag(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(append(pos, *name), func(s string) bool { return strings.Contains(strings.ToUpper(s), privateKeyMark) }) {
		return errors.New("that is a private key; the control plane must never have it. It may be in your shell's history now, so make a new key " +
			"with catboatctl backup keygen, and pass its public key, which starts with age1")
	}
	if len(pos) != 1 || *name == "" {
		return errors.New("usage: catboatctl backup recipients add --name NAME PUBLIC-KEY")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	r, err := confirmed[client.BackupRecipient](*totp, func(code *string) (*http.Response, error) {
		return c.CreateBackupRecipient(ctx, client.BackupRecipientCreate{Name: *name, PublicKey: pos[0], TotpCode: code})
	})
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	printRecipients([]client.BackupRecipient{r})
	fmt.Fprintln(os.Stderr, "backups made from now on are encrypted for this key: check that its private key file is stored safely, away from the server")
	return nil
}

func cmdBackupRecipientRemove(ctx context.Context, args []string) error {
	pos, err := parse(flags("backup recipients remove"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl backup recipients remove KEY")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	rs, err := backupRecipients(ctx, c)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(rs, func(r client.BackupRecipient) bool {
		return r.Id.String() == pos[0] || r.Name == pos[0] || r.PublicKey == pos[0]
	})
	if i < 0 {
		return fmt.Errorf("no backup key %q", pos[0])
	}
	r := rs[i]
	if slices.ContainsFunc(rs[i+1:], func(o client.BackupRecipient) bool { return o.Name == pos[0] }) {
		return fmt.Errorf("several keys are called %q: give the ID or the public key", pos[0])
	}
	if _, err := decode[struct{}](c.DeleteBackupRecipient(ctx, r.Id)); err != nil {
		return err
	}
	if output == "json" {
		return printJSON(r)
	}
	fmt.Printf("%s removed: new backups are not encrypted for %s\nEarlier backups still need its private key: keep the file as long as you keep them.\n", r.Name, shortKey(r.PublicKey))
	if len(rs) == 1 {
		fmt.Println("That was the last key: catboat-server backup makes unencrypted files until you add another.")
	}
	return nil
}

// ---- targets ----

// targetFlags are the settings of a target as flags.
type targetFlags struct {
	fs                                                                        *flag.FlagSet
	endpoint, region, bucket, prefix, addressing, access, secret, every, keep *string
}

func addTargetFlags(fs *flag.FlagSet) targetFlags {
	return targetFlags{fs: fs,
		endpoint:   fs.String("endpoint", "", "the storage's address, such as https://s3.eu-central-1.amazonaws.com"),
		region:     fs.String("region", "", "the bucket's region (default us-east-1; auto for Cloudflare R2)"),
		bucket:     fs.String("bucket", "", "the bucket"),
		prefix:     fs.String("prefix", "", "a folder in the bucket (default none)"),
		addressing: fs.String("addressing", "", "auto, path or virtual: where the bucket's name goes in the URL (default auto)"),
		access:     fs.String("access-key-id", "", "the access key ID"),
		secret:     fs.String("secret-file", "", "read the secret access key from a file (else $"+envBackupSecret+" or a prompt)"),
		every:      fs.String("every", "", "how often: hours or days, such as 6h, 24h or 7d (default 24h)"),
		keep:       fs.String("keep", "", "how many backups to keep, or all: Catboat then deletes none, and the access key needs no permission to (default 14)"),
	}
}

// settings are the flags that were given; the rest is nil.
func (t targetFlags) settings() (client.BackupTargetUpdate, error) {
	var u client.BackupTargetUpdate
	given := map[string]bool{}
	t.fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	str := func(name string, v *string) *string {
		if !given[name] {
			return nil
		}
		return v
	}
	u.Endpoint, u.Region, u.Bucket, u.Prefix = str("endpoint", t.endpoint), str("region", t.region), str("bucket", t.bucket), str("prefix", t.prefix)
	u.Addressing, u.AccessKeyId = str("addressing", t.addressing), str("access-key-id", t.access)
	if given["every"] {
		h, err := hours(*t.every)
		if err != nil {
			return u, err
		}
		u.IntervalHours = &h
	}
	if given["keep"] {
		n := 0
		if *t.keep != "all" {
			var err error
			if n, err = strconv.Atoi(*t.keep); err != nil || n < 1 {
				return u, fmt.Errorf("--keep takes a number of backups, or all, not %q", *t.keep)
			}
		}
		u.KeepCount = &n
	}
	return u, nil
}

// hours reads 6h, 24h or 7d.
func hours(s string) (int, error) {
	unit := 1
	num, ok := strings.CutSuffix(s, "h")
	if !ok {
		if num, ok = strings.CutSuffix(s, "d"); ok {
			unit = 24
		}
	}
	n, err := strconv.Atoi(num)
	if !ok || err != nil || n < 1 {
		return 0, fmt.Errorf("--every takes hours or days, such as 6h or 7d, not %q", s)
	}
	return n * unit, nil
}

// backupSecret reads the secret access key when one is needed: always, or
// only when a file or the environment has it.
func (t targetFlags) backupSecret(needed bool) (*string, error) {
	if !needed && *t.secret == "" && os.Getenv(envBackupSecret) == "" {
		return nil, nil
	}
	s, err := secretArg(*t.secret, envBackupSecret, "secret access key: ")
	if err != nil {
		return nil, err
	}
	if s == "" {
		return nil, errors.New("the secret access key is empty")
	}
	return &s, nil
}

func resolveBackupTarget(ctx context.Context, c *client.Client, ref string) (client.BackupTarget, error) {
	l, err := decode[client.BackupTargetList](c.ListBackupTargets(ctx))
	if err != nil {
		return client.BackupTarget{}, err
	}
	for _, t := range l.Items {
		if t.Id.String() == ref || t.Name == ref {
			return t, nil
		}
	}
	return client.BackupTarget{}, fmt.Errorf("no backup target %q", ref)
}

func every(h int) string {
	if h%24 == 0 {
		return fmt.Sprintf("%dd", h/24)
	}
	return fmt.Sprintf("%dh", h)
}

func keepLabel(n int) string {
	if n == 0 {
		return "all"
	}
	return strconv.Itoa(n)
}

func ago(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func printTargets(l client.BackupTargetList) {
	if l.StaleCopy {
		fmt.Println("A later copy of this control plane is in use, so this one makes no backups and deletes none.")
	}
	tw := table()
	fmt.Fprintln(tw, "NAME\tSTORAGE\tEVERY\tKEEPS\tON\tLAST BACKUP\tNEXT\tPROBLEM")
	for _, t := range l.Items {
		on := "yes"
		if !t.Enabled {
			on = "no"
		}
		problem := "-"
		if t.LastErrorCode != nil {
			problem = fmt.Sprintf("%s, %d in a row", *t.LastErrorCode, t.ConsecutiveFailures)
		} else if t.PruneError != nil {
			problem = "old backups not deleted"
		}
		fmt.Fprintf(tw, "%s\t%s/%s\t%s\t%s\t%s\t%s\t%s\t%s\n", t.Name, t.Endpoint, t.Bucket, every(t.IntervalHours), keepLabel(t.KeepCount), on, ago(t.LastSuccessAt), ago(t.NextRunAt), problem)
	}
	tw.Flush()
	for _, t := range l.Items {
		if t.LastError != nil {
			fmt.Printf("%s: %s\n", t.Name, *t.LastError)
		}
		if t.PruneError != nil {
			fmt.Printf("%s: old backups were not deleted: %s\n", t.Name, *t.PruneError)
		}
	}
}

func printTarget(t client.BackupTarget) {
	fmt.Printf("name:         %s\nid:           %s\nstorage:      %s, region %s, addressing %s\nfolder:       %s/%s\naccess key:   %s\n",
		t.Name, t.Id, t.Endpoint, t.Region, t.Addressing, t.Bucket, t.Folder, t.AccessKeyId)
	keeps := "all; Catboat deletes none"
	if t.LongestRetentionHours != nil {
		keeps = fmt.Sprintf("%d; what is deleted here stays in old backups for up to %s", t.KeepCount, every(*t.LongestRetentionHours))
	}
	state := "off"
	if t.Enabled {
		state = "on, next " + ago(t.NextRunAt)
	}
	fmt.Printf("every:        %s\nkeeps:        %s\nschedule:     %s\n", every(t.IntervalHours), keeps, state)
}

func cmdBackupTargetList(ctx context.Context, args []string) error {
	if _, err := parse(flags("backup targets list"), args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	l, err := decode[client.BackupTargetList](c.ListBackupTargets(ctx))
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	printTargets(l)
	return nil
}

func cmdBackupTargetAdd(ctx context.Context, args []string) error {
	fs := flags("backup targets add")
	name := fs.String("name", "", "what you call the target")
	off := fs.Bool("off", false, "save it, and make no backups yet")
	tf, totp := addTargetFlags(fs), totpFlag(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || *name == "" || *tf.endpoint == "" || *tf.bucket == "" || *tf.access == "" {
		return errors.New("usage: catboatctl backup targets add --name NAME --endpoint URL --bucket BUCKET --access-key-id ID [--region R] [--prefix FOLDER] [--secret-file FILE] [--every 24h] [--keep N|all]")
	}
	u, err := tf.settings()
	if err != nil {
		return err
	}
	secret, err := tf.backupSecret(true)
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	on := !*off
	b := client.BackupTargetCreate{Name: *name, Endpoint: *u.Endpoint, Bucket: *u.Bucket, AccessKeyId: *u.AccessKeyId, SecretAccessKey: *secret,
		Region: u.Region, Prefix: u.Prefix, Addressing: u.Addressing, IntervalHours: u.IntervalHours, KeepCount: u.KeepCount, Enabled: &on}
	t, err := confirmed[client.BackupTarget](*totp, func(code *string) (*http.Response, error) {
		b.TotpCode = code
		return c.CreateBackupTarget(ctx, b)
	})
	if err != nil || output == "json" {
		return orJSON(t, err)
	}
	printTarget(t)
	if t.Enabled {
		fmt.Fprintln(os.Stderr, "the first backup starts now: catboatctl backup list shows how it goes")
	}
	return nil
}

func cmdBackupTargetSet(ctx context.Context, args []string) error {
	fs := flags("backup targets set")
	name := fs.String("name", "", "a new name")
	on := fs.Bool("on", false, "back up on the schedule, starting now")
	off := fs.Bool("off", false, "make no more backups; the ones in the storage stay")
	tf, totp := addTargetFlags(fs), totpFlag(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *on && *off {
		return errors.New("usage: catboatctl backup targets set TARGET [flags]; --on and --off exclude each other")
	}
	u, err := tf.settings()
	if err != nil {
		return err
	}
	u.Name = opt(*name)
	if *on || *off {
		u.Enabled = on
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	t, err := resolveBackupTarget(ctx, c, pos[0])
	if err != nil {
		return err
	}
	// Another storage or access key needs its secret; the stored one is
	// never sent there.
	needed := u.Endpoint != nil && *u.Endpoint != t.Endpoint || u.AccessKeyId != nil && *u.AccessKeyId != t.AccessKeyId
	if u.SecretAccessKey, err = tf.backupSecret(needed); err != nil {
		return err
	}
	if u == (client.BackupTargetUpdate{}) {
		return errors.New("nothing to change: give at least one flag")
	}
	t, err = confirmed[client.BackupTarget](*totp, func(code *string) (*http.Response, error) {
		u.TotpCode = code
		return c.UpdateBackupTarget(ctx, t.Id, u)
	})
	if err != nil || output == "json" {
		return orJSON(t, err)
	}
	printTarget(t)
	return nil
}

func cmdBackupTargetTest(ctx context.Context, args []string) error {
	fs := flags("backup targets test")
	tf := addTargetFlags(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 || len(pos) == 0 && (*tf.endpoint == "" || *tf.bucket == "" || *tf.access == "") {
		return errors.New("usage: catboatctl backup targets test TARGET, or --endpoint URL --bucket BUCKET --access-key-id ID for settings not saved yet")
	}
	u, err := tf.settings()
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	b := client.BackupTargetTest{Endpoint: u.Endpoint, Region: u.Region, Bucket: u.Bucket, Prefix: u.Prefix, Addressing: u.Addressing, AccessKeyId: u.AccessKeyId, KeepCount: u.KeepCount}
	needed := true
	if len(pos) == 1 {
		t, err := resolveBackupTarget(ctx, c, pos[0])
		if err != nil {
			return err
		}
		b.Id = &t.Id
		needed = u.Endpoint != nil && *u.Endpoint != t.Endpoint || u.AccessKeyId != nil && *u.AccessKeyId != t.AccessKeyId
	}
	if b.SecretAccessKey, err = tf.backupSecret(needed); err != nil {
		return err
	}
	r, err := decode[client.BackupTargetTestResult](c.TestBackupTarget(ctx, b))
	if err != nil {
		return err
	}
	if output == "json" {
		if err := printJSON(r); err != nil {
			return err
		}
	} else {
		printTargetTest(r)
	}
	if !r.Passed {
		return exitError(1)
	}
	return nil
}

func printTargetTest(r client.BackupTargetTestResult) {
	tw := table()
	fmt.Fprintln(tw, "STEP\tRESULT\tNEEDED\tDETAIL")
	for _, s := range r.Steps {
		need := "no"
		if s.Required {
			need = "yes"
		}
		var detail []string
		for _, p := range []*string{s.Code, s.Detail} {
			if deref(p) != "" {
				detail = append(detail, *p)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", s.Step, s.Result, need, orDash(strings.Join(detail, ": ")))
	}
	tw.Flush()
	if r.Passed {
		fmt.Println("the storage works with these settings")
	} else {
		fmt.Println("backups can't work with these settings: a step they need failed")
	}
}

func cmdBackupTargetRemove(ctx context.Context, args []string) error {
	pos, err := parse(flags("backup targets remove"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl backup targets remove TARGET")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	t, err := resolveBackupTarget(ctx, c, pos[0])
	if err != nil {
		return err
	}
	if _, err := decode[struct{}](c.DeleteBackupTarget(ctx, t.Id)); err != nil {
		return err
	}
	if output == "json" {
		return printJSON(t)
	}
	fmt.Printf("%s removed. Its backups are still in %s/%s of %s: Catboat deletes none of them, so delete them there when you no longer need them.\n", t.Name, t.Bucket, t.Folder, t.Endpoint)
	return nil
}

// ---- backups ----

// backupPoll is how often --wait asks.
var backupPoll = 2 * time.Second

func done(state string) bool {
	return state == "succeeded" || state == "failed" || state == "interrupted"
}

func cmdBackupRun(ctx context.Context, args []string) error {
	fs := flags("backup run")
	wait := fs.Bool("wait", false, "wait until the backups are done")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errors.New("usage: catboatctl backup run [TARGET] [--wait]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	var b client.BackupRun
	if len(pos) == 1 {
		t, err := resolveBackupTarget(ctx, c, pos[0])
		if err != nil {
			return err
		}
		b.TargetId = &t.Id
	}
	r, err := decode[client.BackupRunResult](c.RunBackups(ctx, b))
	if err != nil {
		return err
	}
	if *wait {
		if err := waitBackups(ctx, c, r.Items); err != nil {
			return err
		}
	}
	if output == "json" {
		if err := printJSON(r); err != nil {
			return err
		}
	} else {
		rs, err := backupRecipients(ctx, c)
		if err != nil {
			return err
		}
		printBackups(r.Items, rs)
		if !*wait {
			fmt.Fprintln(os.Stderr, "catboatctl backup list shows how they go")
		}
	}
	if slices.ContainsFunc(r.Items, func(b client.Backup) bool { return *wait && b.State != "succeeded" }) {
		return exitError(1)
	}
	return nil
}

// waitBackups replaces each backup with how it is until all are done.
func waitBackups(ctx context.Context, c *client.Client, bs []client.Backup) error {
	limit := 100
	for {
		waiting := false
		for i := range bs {
			if done(bs[i].State) {
				continue
			}
			l, err := decode[client.BackupList](c.ListBackups(ctx, &client.ListBackupsParams{TargetId: bs[i].TargetId, Limit: &limit}))
			if err != nil {
				return err
			}
			j := slices.IndexFunc(l.Items, func(b client.Backup) bool { return b.Id == bs[i].Id })
			if j < 0 {
				return fmt.Errorf("backup %s is no longer listed", bs[i].Id)
			}
			if l.Items[j].State != bs[i].State {
				fmt.Fprintf(os.Stderr, "%s: %s\n", bs[i].TargetName, l.Items[j].State)
			}
			bs[i] = l.Items[j]
			waiting = waiting || !done(bs[i].State)
		}
		if !waiting {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backupPoll):
		}
	}
}

func cmdBackupList(ctx context.Context, args []string) error {
	fs := flags("backup list")
	target := fs.String("target", "", "only the backups to this target")
	state := fs.String("state", "", "only these states, comma-separated: queued, running, uploading, succeeded, failed, interrupted")
	limit := fs.Int("limit", 20, "show at most this many (0: all)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	p := client.ListBackupsParams{State: csv(*state)}
	if *target != "" {
		t, err := resolveBackupTarget(ctx, c, *target)
		if err != nil {
			return err
		}
		p.TargetId = &t.Id
	}
	bs, err := fetchAll[client.Backup](func(cursor *string, limit int) (*http.Response, error) {
		p.Cursor, p.Limit = cursor, &limit
		return c.ListBackups(ctx, &p)
	}, max(*limit, 0))
	if err != nil || output == "json" {
		return orJSON(bs, err)
	}
	rs, err := backupRecipients(ctx, c)
	if err != nil {
		return err
	}
	printBackups(bs.Items, rs)
	shown(len(bs.Items), bs.Total)
	return nil
}

// printBackups shows each backup, and below them what the keys they were
// made for are called and what went wrong.
func printBackups(bs []client.Backup, rs []client.BackupRecipient) {
	tw := table()
	fmt.Fprintln(tw, "STARTED\tTARGET\tSTATE\tSIZE\tFILE\tKEYS")
	var keys []string
	for _, b := range bs {
		at := b.CreatedAt
		if b.StartedAt != nil {
			at = *b.StartedAt
		}
		state := b.State
		switch {
		case b.ErrorCode != nil:
			state += " (" + *b.ErrorCode + ")"
		case b.DeletedAt != nil:
			state = "deleted " + b.DeletedAt.Local().Format("2006-01-02")
		case b.State == "succeeded" && !b.SizeChecked:
			state += " (size not checked)"
		}
		sz := "-"
		if b.SizeBytes != nil {
			sz = size(*b.SizeBytes)
		}
		var ks []string
		for _, k := range b.Recipients {
			i := slices.Index(keys, k)
			if i < 0 {
				keys = append(keys, k)
				i = len(keys) - 1
			}
			ks = append(ks, strconv.Itoa(i+1))
		}
		file := deref(b.ObjectKey)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", at.Local().Format("2006-01-02 15:04"), b.TargetName, state, sz, orDash(file[strings.LastIndex(file, "/")+1:]), orDash(strings.Join(ks, ",")))
	}
	tw.Flush()
	if len(keys) > 0 {
		fmt.Println("\nkeys that open them:")
		for i, k := range keys {
			name := "removed since"
			if j := slices.IndexFunc(rs, func(r client.BackupRecipient) bool { return r.PublicKey == k }); j >= 0 {
				name = rs[j].Name
			}
			fmt.Printf("  %d  %s  %s\n", i+1, shortKey(k), name)
		}
	}
	for _, b := range bs {
		if b.Error != nil && b.State != "succeeded" {
			fmt.Printf("%s, %s: %s\n", b.TargetName, b.CreatedAt.Local().Format("2006-01-02 15:04"), *b.Error)
		}
	}
}
