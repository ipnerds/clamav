/*
 *  Copyright (C) 2026 ipnerds and GitHub Copilot. All rights reserved.
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 */

#ifndef __APK_H
#define __APK_H

#include <stdbool.h>

struct cli_ctx_tag;

/**
 * @brief Check whether an archive contains a valid Android manifest.
 *
 * @param ctx Scan context containing the ZIP file map.
 * @return true if AndroidManifest.xml is valid text XML or binary AXML.
 */
bool cli_apk_filetype(struct cli_ctx_tag *ctx);

#endif