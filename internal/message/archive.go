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

// extractArchive returns text segments for the text-like files inside a zip
// container. Office documents are zip files with XML parts, so the same walk
// covers both plain archives and document bodies and metadata.
func extractArchive(p Part) []Segment {
	used := 0
	return expandArchive(p.Content, p, 0, &used)
}

func expandArchive(data []byte, p Part, depth int, used *int) []Segment {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	var segs []Segment
	entries := 0
	for _, f := range zr.File {
		if entries >= maxArchiveEntries {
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
		if f.UncompressedSize64 > maxArchiveEntryBytes {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		content, err := io.ReadAll(io.LimitReader(rc, maxArchiveEntryBytes+1))
		rc.Close()
		if err != nil || len(content) > maxArchiveEntryBytes {
			continue
		}
		if *used+len(content) > maxArchiveTotalBytes {
			break
		}
		*used += len(content)

		child := Part{
			Path:      p.Path + "!" + name,
			MediaType: "text/plain",
			FileName:  name,
			Content:   content,
		}
		if isZipPartName(name) && depth < maxArchiveDepth {
			segs = append(segs, expandArchive(content, child, depth+1, used)...)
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
