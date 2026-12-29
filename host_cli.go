package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
)

func hostCommand(args []string) error {
	if len(args) == 1 && args[0] == "list" {
		hosts, err := listHostRecords(context.Background())
		if err != nil {
			return err
		}
		if hosts == nil {
			hosts = []remoteHost{}
		}
		return printJSON(hosts)
	}
	flags := flag.NewFlagSet("host save --from-file FILE", flag.ContinueOnError)
	path := flags.String("from-file", "", "JSON host configuration file or - for stdin; key file paths in it are read and stored")
	edit := flags.Bool("edit", false, "update an existing host")
	if len(args) == 0 || args[0] != "save" {
		flags.Usage()
		return flag.ErrHelp
	}
	if err := parse(flags, args[1:]); err != nil {
		return err
	}
	var data []byte
	var err error
	if *path == "-" {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, 32769))
	} else {
		data, err = os.ReadFile(localPath(*path))
	}
	if err != nil {
		return err
	}
	var host remoteHost
	if len(data) > 32768 || json.Unmarshal(data, &host) != nil {
		return errors.New("provide a JSON host object")
	}
	result, err := saveHost(context.Background(), hostChange{Host: host, Edit: *edit, guestIdentities: host.GuestIdentities != nil})
	if err != nil {
		return err
	}
	return printJSON(result)
}
