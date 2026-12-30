package message

import (
	"archive/zip"
	"bytes"
	"io"
	"path/filepath"
	"strings"
)

const (
	// Archive unpacking is bounded so a crafted attachment cannot exhaust
	// memory or CPU.
	maxArchiveDepth      = 2
	maxArchiveEntries    = 1000
	maxArchiveEntryBytes = 8 << 20
	maxArchiveTotalBytes = 16 << 20
)

// Exported archive limits are shared with standalone document extraction.
const (
	MaxArchiveDepth      = maxArchiveDepth
	MaxArchiveEntries    = maxArchiveEntries
	MaxArchiveEntryBytes = maxArchiveEntryBytes
	MaxArchiveTotalBytes = maxArchiveTotalBytes
)

// isZipPart reports whether a part may be a zip container, such as a plain
// .zip archive or an Office Open XML document (.docx, .xlsx, .pptx).
func isZipPart(p Part) bool {
	switch strings.ToLower(p.MediaType) {
	case "application/zip", "application/x-zip-compressed",
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		"application/vnd.openxmlformats-officedocument.presentationml.presentation":
		return true
	}
	switch strings.ToLower(filepath.Ext(p.FileName)) {
	case ".zip", ".docx", ".xlsx", ".pptx":
		return true
	}
	return false
}

// ArchiveLimits bounds one bounded zip walk. Zero fields use the built-in
// defaults.
type ArchiveLimits struct {
	Depth      int
	Entries    int
	EntryBytes int
	TotalBytes int
}

// DefaultArchiveLimits returns the built-in archive bounds.
func DefaultArchiveLimits() ArchiveLimits {
	return ArchiveLimits{
		Depth:      maxArchiveDepth,
		Entries:    maxArchiveEntries,
		EntryBytes: maxArchiveEntryBytes,
		TotalBytes: maxArchiveTotalBytes,
	}
}

func (l ArchiveLimits) normalized() ArchiveLimits {
	d := DefaultArchiveLimits()
	if l.Depth <= 0 {
		l.Depth = d.Depth
	}
	if l.Entries <= 0 {
		l.Entries = d.Entries
	}
	if l.EntryBytes <= 0 {
		l.EntryBytes = d.EntryBytes
	}
	if l.TotalBytes <= 0 {
		l.TotalBytes = d.TotalBytes
	}
	return l
}

// ExtractArchivePart returns text segments for the text-like files inside a
// zip container. Standalone document scanning uses the same bounded walk.
func ExtractArchivePart(p Part) []Segment {
	return ExtractArchivePartWithLimits(p, DefaultArchiveLimits())
}

// ExtractArchivePartWithLimits is ExtractArchivePart with caller limits.
func ExtractArchivePartWithLimits(p Part, lim ArchiveLimits) []Segment {
	lim = lim.normalized()
	used := 0
	return expandArchive(p.Content, p, 0, &used, lim)
}

// extractArchive returns text segments for the text-like files inside a zip
// container. Office documents are zip files with XML parts, so the same walk
// covers both plain archives and document bodies and metadata.
func extractArchive(p Part) []Segment {
	return ExtractArchivePartWithLimits(p, DefaultArchiveLimits())
}

func expandArchive(data []byte, p Part, depth int, used *int, lim ArchiveLimits) []Segment {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	var segs []Segment
	entries := 0
	for _, f := range zr.File {
		if entries >= lim.Entries {
			break
		}
		entries++
		if f.FileInfo().IsDir() {
			continue
		}
		name := f.Name
		if name == "" {
			continue
		}
		if f.UncompressedSize64 > uint64(lim.EntryBytes) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		content, err := io.ReadAll(io.LimitReader(rc, int64(lim.EntryBytes)+1))
		rc.Close()
		if err != nil || len(content) > lim.EntryBytes {
			continue
		}
		if *used+len(content) > lim.TotalBytes {
			break
		}
		*used += len(content)

		child := Part{
			Path:      p.Path + "!" + name,
			MediaType: "text/plain",
			FileName:  name,
			Content:   content,
		}
		if isZipPartName(name) && depth < lim.Depth {
			segs = append(segs, expandArchive(content, child, depth+1, used, lim)...)
			continue
		}
		if !isTextExtension(name) {
			continue
		}
		segs = append(segs, Segment{
			Part:      child.Path,
			FileName:  baseName(name),
			MediaType: "text/plain",
			Text:      decodeCharset(content, ""),
		})
	}
	return segs
}

func isZipPartName(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".zip", ".docx", ".xlsx", ".pptx":
		return true
	}
	return false
}

func baseName(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		return name[i+1:]
	}
	return name
}
