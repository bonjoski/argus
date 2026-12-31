package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/shim"
)

func newCacheCmd() *cobra.Command {
	cacheCmd := &cobra.Command{
		Use:   "cache",
		Short: "Manage local SQLite provenance cache",
	}
	cacheCmd.AddCommand(
		newCacheStatsCmd(),
		newCachePruneCmd(),
		newCacheDeleteCmd(),
		newCacheClearCmd(),
		newCacheSeedCmd(),
		newCacheExportCmd(),
	)
	return cacheCmd
}

func newCacheStatsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "stats",
		Short: "Display cache entry counts and disk metrics",
		RunE: func(cmd *cobra.Command, args []string) error {
			dbPath, err := cache.DefaultCachePath()
			if err != nil {
				return err
			}
			store, err := cache.NewSQLiteStore(dbPath)
			if err != nil {
				return fmt.Errorf("failed to open cache: %w", err)
			}
			defer store.Close()

			stats, err := store.Stats(context.Background())
			if err != nil {
				return err
			}
			fmt.Printf("Cache Location:  %s\n", dbPath)
			fmt.Printf("Total Entries:   %d\n", stats.TotalEntries)
			fmt.Printf("Expired Entries: %d\n", stats.ExpiredEntries)
			return nil
		},
	}
}

func newCachePruneCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "prune",
		Short: "Delete all expired cache entries",
		RunE: func(cmd *cobra.Command, args []string) error {
			dbPath, err := cache.DefaultCachePath()
			if err != nil {
				return err
			}
			store, err := cache.NewSQLiteStore(dbPath)
			if err != nil {
				return fmt.Errorf("failed to open cache: %w", err)
			}
			defer store.Close()
			pruned, err := store.Prune(context.Background())
			if err != nil {
				return err
			}
			fmt.Printf("Pruned %d expired entries from %s\n", pruned, dbPath)
			return nil
		},
	}
}

func newCacheDeleteCmd() *cobra.Command {
	var deleteEco string
	deleteCmd := &cobra.Command{
		Use:   "delete <ecosystem> <package>[@version] | <ecosystem>:<package>[@version]",
		Short: "Delete cached provenance and report entries for a package",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			eco, rawSpec, err := parseVetSpec(args, deleteEco)
			if err != nil {
				return err
			}
			pkgName, version, err := shim.ParseAndValidatePackageSpec(eco, rawSpec)
			if err != nil {
				return err
			}
			dbPath, err := cache.DefaultCachePath()
			if err != nil {
				return err
			}
			target := fmt.Sprintf("%s:%s", eco, pkgName)
			if version != "" {
				target = fmt.Sprintf("%s@%s", target, version)
			}
			if _, err := os.Lstat(dbPath); os.IsNotExist(err) {
				fmt.Fprintf(cmd.OutOrStdout(), "Deleted 0 cache entries for %s from %s\n", target, dbPath)
				return nil
			}
			store, err := cache.NewSQLiteStore(dbPath)
			if err != nil {
				return fmt.Errorf("failed to open cache: %w", err)
			}
			defer store.Close()
			deleted, err := store.Delete(context.Background(), eco, pkgName, version)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Deleted %d cache entries for %s from %s\n", deleted, target, dbPath)
			return nil
		},
	}
	deleteCmd.Flags().StringVarP(&deleteEco, "ecosystem", "e", "", "Package ecosystem (npm, pypi, cargo, go, rubygems, maven, packagist, nuget, pub, hex, swift)")
	return deleteCmd
}

func newCacheClearCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "clear",
		Short: "Delete all cached provenance and report entries",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			dbPath, err := cache.DefaultCachePath()
			if err != nil {
				return err
			}
			if _, err := os.Lstat(dbPath); os.IsNotExist(err) {
				fmt.Fprintf(cmd.OutOrStdout(), "Cleared 0 cache entries from %s\n", dbPath)
				return nil
			}
			store, err := cache.NewSQLiteStore(dbPath)
			if err != nil {
				return fmt.Errorf("failed to open cache: %w", err)
			}
			defer store.Close()
			cleared, err := store.Clear(context.Background())
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Cleared %d cache entries from %s\n", cleared, dbPath)
			return nil
		},
	}
}

func newCacheSeedCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "seed <bundle.db>",
		Short: "Import a pre-seeded SQLite cache bundle for air-gapped runners",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			seedPath := args[0]
			dbPath, err := cache.DefaultCachePath()
			if err != nil {
				return err
			}
			data, err := os.ReadFile(seedPath)
			if err != nil {
				return fmt.Errorf("failed to read seed bundle %s: %w", seedPath, err)
			}
			if err := os.WriteFile(dbPath, data, 0644); err != nil {
				return fmt.Errorf("failed to seed cache at %s: %w", dbPath, err)
			}
			fmt.Printf("Successfully seeded cache at %s from %s (%d bytes)\n", dbPath, seedPath, len(data))
			return nil
		},
	}
}

func newCacheExportCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "export <bundle.db>",
		Short: "Export current SQLite cache bundle for air-gapped distribution",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			exportPath := args[0]
			dbPath, err := cache.DefaultCachePath()
			if err != nil {
				return err
			}
			data, err := os.ReadFile(dbPath)
			if err != nil {
				return fmt.Errorf("failed to read cache database %s: %w", dbPath, err)
			}
			if err := os.WriteFile(exportPath, data, 0644); err != nil {
				return fmt.Errorf("failed to export cache bundle to %s: %w", exportPath, err)
			}
			fmt.Printf("Successfully exported cache bundle to %s (%d bytes)\n", exportPath, len(data))
			return nil
		},
	}
}
