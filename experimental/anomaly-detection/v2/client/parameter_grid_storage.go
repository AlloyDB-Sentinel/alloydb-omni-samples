package main

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

var gridCSVHeader = []string{"profile", "seed", "max_order", "window_size", "calibration_percentile", "precision", "recall", "accuracy"}

type gridCompletion struct {
	Manifest string
	Files    map[string]string
}

func gridAtomic(path string, data []byte) error {
	if err := os.WriteFile(path+".tmp", data, 0644); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func gridJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return gridAtomic(path, append(data, '\n'))
}

func gridHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func gridDigest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func gridDone(path, manifest string) (bool, error) {
	data, err := os.ReadFile(filepath.Join(path, "complete.json"))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var done gridCompletion
	if err = json.Unmarshal(data, &done); err != nil {
		return false, err
	}
	if done.Manifest != manifest {
		return false, fmt.Errorf("grid completion belongs to a different manifest: %s", path)
	}
	for name, want := range done.Files {
		got, err := gridHash(filepath.Join(path, name))
		if err != nil || got != want {
			return false, fmt.Errorf("completed grid artifact changed: %s (%v)", filepath.Join(path, name), err)
		}
	}
	return true, nil
}

func gridMark(path, manifest string, names []string) error {
	files := map[string]string{}
	for _, name := range names {
		hash, err := gridHash(filepath.Join(path, name))
		if err != nil {
			return err
		}
		files[name] = hash
	}
	return gridJSON(filepath.Join(path, "complete.json"), gridCompletion{manifest, files})
}

func gridWriteResults(path, profile string, seed, width int, orders []int, percentiles []float64, cache gridScoreCache) error {
	var b strings.Builder
	w := csv.NewWriter(&b)
	if err := w.Write(gridCSVHeader); err != nil {
		return err
	}
	audit := []map[string]any{}
	for _, order := range orders {
		data := cache.Orders[order]
		sorted := append([]float64(nil), data.Calibration...)
		sort.Float64s(sorted)
		for _, p := range percentiles {
			cutoff, err := empiricalThreshold(sorted, p)
			if err != nil {
				return err
			}
			m, err := gridEvaluate(data.Validation, cache.ExpectedAnomalous, cutoff)
			if err != nil {
				return err
			}
			row := []string{profile, strconv.Itoa(seed), strconv.Itoa(order), strconv.Itoa(width), strconv.FormatFloat(p, 'g', -1, 64), number(m.Precision), number(m.Recall), number(m.Accuracy)}
			if err = w.Write(row); err != nil {
				return err
			}
			audit = append(audit, map[string]any{"max_order": order, "percentile": p, "raw_cutoff": cutoff, "tp": m.TP, "fp": m.FP, "tn": m.TN, "fn": m.FN})
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	if err := gridAtomic(filepath.Join(path, "results.csv"), []byte(b.String())); err != nil {
		return err
	}
	return gridJSON(filepath.Join(path, "verification.json"), audit)
}

func gridMerge(root string) error {
	files, err := filepath.Glob(filepath.Join(root, "batches", "*", "window-*", "results.csv"))
	if err != nil {
		return err
	}
	sort.Strings(files)
	rows := [][]string{}
	for _, file := range files {
		if _, e := os.Stat(filepath.Join(filepath.Dir(file), "complete.json")); os.IsNotExist(e) {
			continue
		} else if e != nil {
			return e
		}
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		data, e := csv.NewReader(f).ReadAll()
		f.Close()
		if e != nil {
			return e
		}
		if len(data) == 0 || strings.Join(data[0], ",") != strings.Join(gridCSVHeader, ",") {
			return fmt.Errorf("incompatible grid CSV %s", file)
		}
		rows = append(rows, data[1:]...)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		for _, col := range []int{1, 2, 3, 4} {
			x, _ := strconv.ParseFloat(a[col], 64)
			y, _ := strconv.ParseFloat(b[col], 64)
			if x != y {
				return x < y
			}
		}
		return false
	})
	var b strings.Builder
	w := csv.NewWriter(&b)
	w.Write(gridCSVHeader)
	for _, row := range rows {
		w.Write(row)
	}
	w.Flush()
	if err = w.Error(); err != nil {
		return err
	}
	return gridAtomic(filepath.Join(root, "results.csv"), []byte(b.String()))
}
