#import "unarchive.h"

#include "archive.h"
#include "archive_entry.h"

static int
copy_data(struct archive *ar, struct archive *aw, NSProgress *progress)
{
  int r;
  const void *buff;
  size_t size;
  la_int64_t offset;

  for (;;) {
    r = archive_read_data_block(ar, &buff, &size, &offset);
    if (r == ARCHIVE_EOF)
      return (ARCHIVE_OK);
    if (r < ARCHIVE_OK)
      return (r);
    r = archive_write_data_block(aw, buff, size, offset);
    if (r < ARCHIVE_OK) {
      fprintf(stderr, "%s\n", archive_error_string(aw));
      return (r);
    }
    progress.completedUnitCount += size;
  }
}

static int extractArchive(NSString* fileToExtract, NSString* extractionPath, NSProgress* progress, BOOL protectedBundle)
{
    struct archive *a;
    struct archive *ext;
    struct archive_entry *entry;
    int flags;
    int r;

    /* Select which attributes we want to restore. */
    flags = ARCHIVE_EXTRACT_TIME;
    flags |= ARCHIVE_EXTRACT_PERM;
    flags |= ARCHIVE_EXTRACT_ACL;
    flags |= ARCHIVE_EXTRACT_FFLAGS;
    flags |= ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_SECURE_SYMLINKS;
    NSString *root = extractionPath.stringByResolvingSymlinksInPath;

    // Calculate decompressed size
    a = archive_read_new();
    archive_read_support_format_all(a);
    archive_read_support_filter_all(a);
    if ((r = archive_read_open_filename(a, fileToExtract.fileSystemRepresentation, 10240))) {
        archive_read_free(a);
        return 1;
    }
    while ((r = archive_read_next_header(a, &entry)) != ARCHIVE_EOF) {
        if (r < ARCHIVE_OK)
            fprintf(stderr, "%s\n", archive_error_string(a));
        if (r < ARCHIVE_WARN) {
            archive_read_close(a);
            archive_read_free(a);
            return 1;
        }
        progress.totalUnitCount += archive_entry_size(entry);
    }
    archive_read_close(a);
    archive_read_free(a);

    // Re-open the archive and extract
    a = archive_read_new();
    archive_read_support_format_all(a);
    archive_read_support_filter_all(a);
    if ((r = archive_read_open_filename(a, fileToExtract.fileSystemRepresentation, 10240))) {
        archive_read_free(a);
        return 1;
    }
    ext = archive_write_disk_new();
    archive_write_disk_set_options(ext, flags);
    archive_write_disk_set_standard_lookup(ext);

    while ((r = archive_read_next_header(a, &entry)) != ARCHIVE_EOF) {
        if (r == ARCHIVE_EOF)
            break;
        if (r < ARCHIVE_OK)
            fprintf(stderr, "%s\n", archive_error_string(a));
        if (r < ARCHIVE_WARN)
            break;
        
        const char *name = archive_entry_pathname(entry);
        NSString *relative = name ? [NSString stringWithUTF8String:name] : nil;
        mode_t type = archive_entry_filetype(entry);
        if (!relative.length || relative.isAbsolutePath || [relative.pathComponents containsObject:@".."] ||
            archive_entry_hardlink(entry) || !(type == AE_IFREG || type == AE_IFDIR || type == AE_IFLNK)) {
            r = ARCHIVE_FATAL;
            break;
        }
        NSString *output = [root stringByAppendingPathComponent:relative];
        if (type == AE_IFLNK) {
            const char *rawTarget = archive_entry_symlink(entry);
            NSString *target = rawTarget ? [NSString stringWithUTF8String:rawTarget] : nil;
            NSString *resolved = [[output.stringByDeletingLastPathComponent stringByAppendingPathComponent:target ?: @""] stringByStandardizingPath];
            if (protectedBundle || !target.length || target.isAbsolutePath || ![resolved hasPrefix:[root stringByAppendingString:@"/"]]) {
                r = ARCHIVE_FATAL;
                break;
            }
        }
        archive_entry_set_pathname(entry, output.fileSystemRepresentation);
        r = archive_write_header(ext, entry);
        if (r < ARCHIVE_WARN) break;
        if (archive_entry_size(entry) > 0) {
            r = copy_data(a, ext, progress);
            if (r < ARCHIVE_OK) break;
        }
        r = archive_write_finish_entry(ext);
        if (r < ARCHIVE_WARN) break;
    }
    BOOL complete = r == ARCHIVE_EOF;
    archive_read_close(a);
    archive_read_free(a);
    if (archive_write_close(ext) != ARCHIVE_OK) complete = NO;
    archive_write_free(ext);
    
    return complete ? 0 : 1;
}

int extract(NSString *source, NSString *destination, NSProgress *progress) {
    return extractArchive(source, destination, progress, NO);
}

int extractProtectedIPA(NSString *source, NSString *destination, NSProgress *progress) {
    return extractArchive(source, destination, progress, YES);
}
