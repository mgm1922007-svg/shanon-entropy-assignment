#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SAMPLE_LIMIT ((size_t)1 << 20)   /* 1 MiB */

/* H = -sum(p * log2(p)) over the byte values that occur. */
static double entropy_from_counts(const size_t counts[256], size_t total)
{
    double h = 0.0;
    if (total == 0)
        return 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] == 0)
            continue;
        double p = (double)counts[i] / (double)total;
        h -= p * log2(p);
    }
    return h;
}

double shannon_entropy(const uint8_t *buf, size_t len)
{
    size_t counts[256] = {0};

    if (buf == NULL || len == 0)
        return 0.0;
    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;
    return entropy_from_counts(counts, len);
}

/* Entropy of the first 1 MiB of a regular file; *len gets the number of
 * bytes read. Returns 0 on success, -1 on error. */
static int file_entropy(const char *path, double *out, size_t *len)
{
    if (path == NULL)
        return -1;

    /* O_NOFOLLOW rejects symlinks; O_NONBLOCK avoids hanging on a FIFO. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    /* Check the opened descriptor, not the path, to avoid a race. */
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    size_t counts[256] = {0};
    size_t total = 0;
    uint8_t chunk[8192];

    while (total < SAMPLE_LIMIT) {
        size_t want = SAMPLE_LIMIT - total;
        if (want > sizeof chunk)
            want = sizeof chunk;

        ssize_t got = read(fd, chunk, want);
        if (got < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (got == 0)
            break;

        for (ssize_t i = 0; i < got; i++)
            counts[chunk[i]]++;
        total += (size_t)got;
    }

    close(fd);
    *out = entropy_from_counts(counts, total);
    *len = total;
    return 0;
}

int looks_encrypted(const char *path, double threshold)
{
    double h;
    size_t len;

    if (file_entropy(path, &h, &len) != 0)
        return -1;
    /* An empty file is never flagged, even if threshold <= 0. */
    if (len == 0)
        return 0;
    return h >= threshold ? 1 : 0;
}

/* Returns a malloc'd "dir/name", or NULL if out of memory. */
static char *join_path(const char *dir, const char *name)
{
    size_t dlen = strlen(dir);
    const char *sep = (dlen > 0 && dir[dlen - 1] == '/') ? "" : "/";
    size_t size = dlen + strlen(sep) + strlen(name) + 1;

    char *path = malloc(size);
    if (path != NULL)
        snprintf(path, size, "%s%s%s", dir, sep, name);
    return path;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t n = 0;
    struct dirent *entry;

    while (n < max && (entry = readdir(d)) != NULL) {
        char *path = join_path(dir, entry->d_name);
        if (path == NULL)
            break;
        /* looks_encrypted() returns -1 for ".", "..", subdirs, symlinks. */
        if (looks_encrypted(path, threshold) == 1)
            flagged[n++] = path;
        else
            free(path);
    }

    closedir(d);
    return n;
}

/* ---------------- Bonus: low-to-high entropy burst ---------------- */

struct tracked {
    char *path;
    int high;          /* was the file high-entropy at the last check? */
    int jumped;        /* has it jumped from low to high? */
    time_t jumped_at;  /* when that jump was observed */
};

/*
 * Call periodically on the same directory. The first call records a baseline.
 * Returns 1 if at least min_jumps files went from below threshold to at or
 * above it within the last window_sec seconds, 0 if not, -1 on error.
 * Passing dir == NULL frees the history. Only one directory is tracked at a
 * time (switching directories resets it), and it is not thread-safe.
 */
int detect_entropy_burst(const char *dir, double threshold,
                         time_t window_sec, size_t min_jumps);

int detect_entropy_burst(const char *dir, double threshold,
                         time_t window_sec, size_t min_jumps)
{
    static struct tracked *files;
    static size_t count, capacity;
    static char *tracked_dir;

    if (dir == NULL || tracked_dir == NULL || strcmp(dir, tracked_dir) != 0) {
        for (size_t i = 0; i < count; i++)
            free(files[i].path);
        free(files);
        free(tracked_dir);
        files = NULL;
        tracked_dir = NULL;
        count = capacity = 0;
        if (dir == NULL)
            return 0;
    }

    DIR *d = opendir(dir);
    if (d == NULL)
        return -1;

    if (tracked_dir == NULL) {
        tracked_dir = strdup(dir);
        if (tracked_dir == NULL) {
            closedir(d);
            return -1;
        }
    }

    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        closedir(d);
        return -1;
    }

    struct dirent *entry;
    while ((entry = readdir(d)) != NULL) {
        char *path = join_path(dir, entry->d_name);
        if (path == NULL) {
            closedir(d);
            return -1;
        }

        int result = looks_encrypted(path, threshold);
        if (result < 0) {
            free(path);
            continue;
        }

        size_t i = 0;
        while (i < count && strcmp(files[i].path, path) != 0)
            i++;

        if (i < count) {
            if (result == 1 && !files[i].high) {
                files[i].jumped = 1;
                files[i].jumped_at = now.tv_sec;
            } else if (result == 0) {
                files[i].jumped = 0;
            }
            files[i].high = result;
            free(path);
            continue;
        }

        if (count == capacity) {
            size_t bigger = capacity ? capacity * 2 : 64;
            struct tracked *tmp = realloc(files, bigger * sizeof *files);
            if (tmp == NULL) {
                free(path);
                closedir(d);
                return -1;
            }
            files = tmp;
            capacity = bigger;
        }
        files[count++] = (struct tracked){ path, result, 0, 0 };
    }
    closedir(d);

    size_t recent = 0;
    for (size_t i = 0; i < count; i++)
        if (files[i].jumped && now.tv_sec - files[i].jumped_at <= window_sec)
            recent++;

    return recent >= min_jumps ? 1 : 0;
}

