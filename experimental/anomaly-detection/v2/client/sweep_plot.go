package main

import (
	"encoding/csv"
	"fmt"
	"image/color"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gonum.org/v1/plot"
	"gonum.org/v1/plot/plotter"
	"gonum.org/v1/plot/vg"
	"gonum.org/v1/plot/vg/draw"
	"gonum.org/v1/plot/vg/vgimg"
)

func plotSweep(out string, rows []sweepRow, fprLimit float64) error {
	grouped := aggregate(rows)
	summary, err := os.Create(filepath.Join(out, "summary.csv"))
	if err != nil {
		return err
	}
	w := csv.NewWriter(summary)
	if err = w.Write([]string{"parameter", "value", "metric", "mean", "sample_sd", "defined_repeats"}); err != nil {
		summary.Close()
		return err
	}
	var report strings.Builder
	fmt.Fprintf(&report, "Recall-first candidates with mean FPR <= %.3f. Exploratory results, not held-out optimality.\nError bars: +/- one sample standard deviation across seeds (not confidence intervals).\n", fprLimit)
	names := make([]string, 0, len(grouped))
	for name := range grouped {
		names = append(names, name)
	}
	sort.Strings(names)
	colors := []color.Color{color.RGBA{40, 90, 200, 255}, color.RGBA{220, 65, 45, 255}, color.RGBA{30, 150, 85, 255}, color.RGBA{150, 70, 170, 255}, color.RGBA{180, 120, 0, 255}}
	for _, name := range names {
		points := grouped[name]
		var best *aggregatePoint
		for i := range points {
			p := &points[i]
			for j, metric := range metricNames {
				if p.N[j] > 0 {
					if err = w.Write([]string{name, fmt.Sprint(p.Value), metric, fmt.Sprint(p.Means[j]), fmt.Sprint(p.SD[j]), fmt.Sprint(p.N[j])}); err != nil {
						summary.Close()
						return err
					}
				}
			}
			if p.N[1] > 0 && p.N[3] > 0 && p.Means[3] <= fprLimit && (best == nil || p.Means[1] > best.Means[1] || (p.Means[1] == best.Means[1] && p.Means[3] < best.Means[3])) {
				best = p
			}
		}
		low, high := math.Inf(1), math.Inf(-1)
		for _, point := range points {
			if point.N[1] > 0 {
				low = math.Min(low, point.Means[1])
				high = math.Max(high, point.Means[1])
			}
		}
		if !math.IsInf(low, 1) {
			fmt.Fprintf(&report, "%s: %d settings; recall range %.4f–%.4f (%.2f percentage points across the tested range)\n", name, len(points), low, high, 100*(high-low))
		}
		if best == nil {
			fmt.Fprintf(&report, "%s: no setting meets the false-alarm limit\n", name)
		} else {
			fmt.Fprintf(&report, "%s=%g: recall %s, precision %s, accuracy %s, FPR %s, segment recall %s\n", name, best.Value, aggregateMetric(*best, 1), aggregateMetric(*best, 0), aggregateMetric(*best, 2), aggregateMetric(*best, 3), aggregateMetric(*best, 6))
		}
		p := plot.New()
		p.Title.Text = name + " (single seed; exploratory)"
		if points[0].N[1] > 1 {
			p.Title.Text = name + " (mean; error bars = seed SD)"
		}
		p.X.Label.Text = name
		p.Y.Label.Text = "Fraction"
		p.Y.Min = 0
		p.Y.Max = 1
		p.Legend.Top = true
		p.Legend.YOffs = -vg.Points(40)
		if name != "calibration_percentile" && name != "max_n" && name != "window_length" {
			p.X.Scale = plot.LogScale{}
			p.X.Tick.Marker = plot.LogTicks{}
		}
		for k, j := range []int{0, 1, 2, 3, 6} {
			xy := plotter.XYs{}
			errs := plotter.YErrors{}
			for _, point := range points {
				if point.N[j] > 0 {
					xy = append(xy, plotter.XY{X: point.Value, Y: point.Means[j]})
					errs = append(errs, struct{ Low, High float64 }{math.Min(point.SD[j], point.Means[j]), math.Min(point.SD[j], 1-point.Means[j])})
				}
			}
			if len(xy) == 0 {
				continue
			}
			line, dots, e := plotter.NewLinePoints(xy)
			if e != nil {
				return e
			}
			line.Color = colors[k]
			dots.Color = colors[k]
			dots.Radius = vg.Points(2)
			bars, e := plotter.NewYErrorBars(struct {
				plotter.XYs
				plotter.YErrors
			}{xy, errs})
			if e != nil {
				return e
			}
			bars.LineStyle.Color = colors[k]
			p.Add(line, dots, bars)
			p.Legend.Add(metricNames[j], line)
		}
		// A single fractional x-value otherwise gets expanded by +/-1 by
		// gonum, crossing zero and making logarithmic ticks panic.
		if name != "calibration_percentile" && name != "max_n" && name != "window_length" {
			p.X.Min = points[0].Value * 0.9
			p.X.Max = points[len(points)-1].Value * 1.1
		}
		for _, ext := range []string{"png", "svg"} {
			if err = p.Save(10*vg.Inch, 5*vg.Inch, filepath.Join(out, name+"."+ext)); err != nil {
				return err
			}
		}
	}
	w.Flush()
	err = w.Error()
	closeErr := summary.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if points, ok := grouped["window_length"]; ok {
		if err = plotWindowStudy(out, points); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(out, "candidates.txt"), []byte(report.String()), 0644)
}

// Separate false alarms from detection rates so small FPR changes stay visible.
func plotWindowStudy(out string, points []aggregatePoint) error {
	plots := [][]*plot.Plot{{plot.New()}, {plot.New()}}
	colors := []color.Color{color.RGBA{37, 99, 235, 255}, color.RGBA{234, 88, 12, 255}, color.RGBA{22, 130, 74, 255}, color.RGBA{124, 58, 237, 255}}
	for row, panel := range plots {
		p := panel[0]
		p.X.Label.Text = "Window length (actions)"
		p.Y.Label.Text = "Fraction of windows"
		p.X.Min = points[0].Value
		p.X.Max = points[len(points)-1].Value
		if p.X.Min == p.X.Max {
			p.X.Min--
			p.X.Max++
		}
		p.Y.Min = 0
		p.Y.Max = 1
		p.Y.Min = .7
		p.Title.Text = "Detection quality — single seed, exploratory (zoomed axis)"
		if points[0].N[1] > 1 {
			p.Title.Text = "Detection quality — means; bars: ±1 seed SD (zoomed axis)"
		}
		indices := []int{0, 1, 2}
		if row == 1 {
			p.Y.Min = 0
			p.Title.Text = "False alarms among normal windows"
			if points[0].N[3] > 1 {
				p.Title.Text += " — means; bars: ±1 seed SD"
			}
			indices = []int{3}
			p.Y.Max = .02
		}
		p.Add(plotter.NewGrid())
		p.Legend.Left = true
		for k, j := range indices {
			xy := plotter.XYs{}
			errs := plotter.YErrors{}
			for _, point := range points {
				if point.N[j] > 0 {
					xy = append(xy, plotter.XY{X: point.Value, Y: point.Means[j]})
					errs = append(errs, struct{ Low, High float64 }{math.Min(point.SD[j], point.Means[j]), math.Min(point.SD[j], 1-point.Means[j])})
					if row == 1 {
						p.Y.Max = math.Max(p.Y.Max, math.Min(1, point.Means[j]+point.SD[j])*1.2)
					}
				}
			}
			if len(xy) == 0 {
				continue
			}
			line, dots, err := plotter.NewLinePoints(xy)
			if err != nil {
				return err
			}
			c := colors[k]
			if row == 1 {
				c = colors[3]
			}
			line.Color = c
			line.Width = vg.Points(2)
			dots.Color = c
			dots.Radius = vg.Points(3)
			p.Add(line, dots)
			bars, err := plotter.NewYErrorBars(struct {
				plotter.XYs
				plotter.YErrors
			}{xy, errs})
			if err != nil {
				return err
			}
			bars.LineStyle.Color = c
			p.Add(bars)
			p.Legend.Add(metricNames[j], line)
		}
	}
	canvas := vgimg.New(11*vg.Inch, 7*vg.Inch)
	dc := draw.New(canvas)
	tiles := draw.Tiles{Rows: 2, Cols: 1, PadX: vg.Points(12), PadY: vg.Points(20), PadTop: vg.Points(12), PadBottom: vg.Points(8), PadLeft: vg.Points(8), PadRight: vg.Points(12)}
	aligned := plot.Align(plots, tiles, dc)
	for row := range plots {
		plots[row][0].Draw(aligned[row][0])
	}
	f, err := os.Create(filepath.Join(out, "window_length_detail.png"))
	if err != nil {
		return err
	}
	png := vgimg.PngCanvas{Canvas: canvas}
	_, err = png.WriteTo(f)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}
