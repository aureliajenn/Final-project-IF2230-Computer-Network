package main

import (
	"flag"
	"fmt"
	"os"

	"magi-system/internal/cli"
	"magi-system/internal/config"
)

func main() {
	topoFile := flag.String("load", "", "Topology JSON file to load on startup")
	flag.Parse()

	topo := config.NewTopology()

	if *topoFile != "" {
		if err := topo.Load(*topoFile); err != nil {
			fmt.Fprintf(os.Stderr, "[MAGI] Failed to load topology '%s': %v\n", *topoFile, err)
			os.Exit(1)
		}
		fmt.Printf("[MAGI] Loaded topology from '%s' (%d nodes).\n",
			*topoFile, topo.NodeCount())
	}

	c := cli.New(topo)
	c.Run()
}