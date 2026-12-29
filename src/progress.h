/* progress.h - what the raw copy is doing right now, shared by c0f-ntfs.exe (writes) and c0f.exe (reads). A small block of shared memory: nothing is
 * written to the disk of the examined system. SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#ifndef C0F_PROGRESS_H
#define C0F_PROGRESS_H
#include <windows.h>
#define C0F_PROG_ENV L"C0F_PROGRESS"      /* environment variable with the name of the block */
#define C0F_PROG_MAGIC 0x50463043u
#define C0F_PROG_PATH 2000
typedef struct {
  DWORD magic;
  volatile LONG seq;                      /* odd while the path is being changed */
  volatile LONG size_lo, size_hi;         /* size of the current file; (-1, -1) = not known yet */
  volatile LONG done_lo, done_hi;         /* bytes read so far */
  char path[C0F_PROG_PATH];               /* UTF-8 */
} c0f_prog;
#endif
