/*
 *  Copyright (C) 2026 ipnerds and GitHub Copilot. All rights reserved.
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "apk.h"
#include "others.h"
#include "unzip.h"
#include <libxml/xmlreader.h>

#define APK_MANIFEST_NAME "AndroidManifest.xml"
#define APK_MANIFEST_NAME_SIZE (sizeof(APK_MANIFEST_NAME) - 1)
#define APK_ANDROID_NAMESPACE "http://schemas.android.com/apk/res/android"
#define APK_XML_TYPE 0x0003
#define APK_STRING_POOL_TYPE 0x0001
#define APK_RESOURCE_MAP_TYPE 0x0180
#define APK_START_NAMESPACE_TYPE 0x0100
#define APK_START_ELEMENT_TYPE 0x0102
#define APK_MANIFEST_MAX_SIZE (16U * 1024U * 1024U)

static uint16_t apk_u16(const unsigned char *data)
{
    return (uint16_t)data[0] | ((uint16_t)data[1] << 8);
}

static uint32_t apk_u32(const unsigned char *data)
{
    return (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
           ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
}

static bool apk_range_valid(size_t offset, size_t length, size_t total)
{
    return offset <= total && length <= total - offset;
}

static bool apk_string_equals(const unsigned char *pool, size_t pool_size, uint32_t index, const char *expected)
{
    uint32_t string_count, strings_start, offset;
    size_t position, length = strlen(expected), i;
    bool utf8;

    if (pool_size < 28 || apk_u16(pool) != APK_STRING_POOL_TYPE) {
        return false;
    }

    string_count = apk_u32(pool + 8);
    strings_start = apk_u32(pool + 20);
    utf8          = (apk_u32(pool + 16) & 0x00000100U) != 0;
    if (index >= string_count || !apk_range_valid(28, (size_t)string_count * 4, pool_size) ||
        !apk_range_valid(strings_start, 1, pool_size)) {
        return false;
    }

    offset = apk_u32(pool + 28 + (size_t)index * 4);
    if (offset > pool_size - strings_start) {
        return false;
    }
    position = strings_start + offset;

    if (utf8) {
        uint8_t value;

        if (position >= pool_size) {
            return false;
        }
        value = pool[position++];
        if (value & 0x80) {
            if (position >= pool_size) {
                return false;
            }
            position++;
        }
        if (position >= pool_size) {
            return false;
        }
        value = pool[position++];
        if (value & 0x80) {
            if (position >= pool_size) {
                return false;
            }
            position++;
        }
        if (length != value || !apk_range_valid(position, length, pool_size)) {
            return false;
        }
        return memcmp(pool + position, expected, length) == 0;
    }

    if (position + 2 > pool_size) {
        return false;
    }
    {
        uint16_t value = apk_u16(pool + position);
        position += 2;
        if (value & 0x8000U) {
            if (position + 2 > pool_size) {
                return false;
            }
            value = (uint16_t)((value & 0x7fffU) << 8) | pool[position + 1];
            position += 2;
        }
        if (length != value || !apk_range_valid(position, length * 2 + 2, pool_size)) {
            return false;
        }
        for (i = 0; i < length; i++) {
            if (pool[position + i * 2] != (unsigned char)expected[i] || pool[position + i * 2 + 1] != 0) {
                return false;
            }
        }
    }
    return true;
}

static bool apk_string_index_valid(const unsigned char *pool, size_t pool_size, uint32_t index)
{
    uint32_t string_count, strings_start, offset;

    if (pool_size < 28 || apk_u16(pool) != APK_STRING_POOL_TYPE) {
        return false;
    }
    string_count = apk_u32(pool + 8);
    strings_start = apk_u32(pool + 20);
    if (index >= string_count || !apk_range_valid(28, (size_t)string_count * 4, pool_size) ||
        !apk_range_valid(strings_start, 1, pool_size)) {
        return false;
    }
    offset = apk_u32(pool + 28 + (size_t)index * 4);
    return offset <= pool_size - strings_start;
}

static bool apk_is_binary_manifest(const unsigned char *data, size_t size)
{
    size_t offset, root_depth = 0;
    uint16_t i;
    bool have_pool = false, have_namespace = false, have_manifest = false, have_package = false;
    const unsigned char *pool = NULL;
    size_t pool_size = 0;

    if (size < 8 || apk_u16(data) != APK_XML_TYPE || apk_u16(data + 2) < 8 || apk_u32(data + 4) > size) {
        return false;
    }
    offset = apk_u16(data + 2);
    while (offset < apk_u32(data + 4)) {
        uint16_t type;
        uint16_t header_size;
        uint32_t chunk_size;

        if (!apk_range_valid(offset, 8, size)) {
            return false;
        }
        type        = apk_u16(data + offset);
        header_size = apk_u16(data + offset + 2);
        chunk_size  = apk_u32(data + offset + 4);
        if (header_size < 8 || chunk_size < header_size || !apk_range_valid(offset, chunk_size, size)) {
            return false;
        }

        if (type == APK_STRING_POOL_TYPE && !have_pool) {
            pool = data + offset;
            pool_size = chunk_size;
            have_pool = true;
        } else if (type == APK_START_NAMESPACE_TYPE && have_pool && header_size >= 24 &&
                   apk_string_equals(pool, pool_size, apk_u32(data + offset + 20), APK_ANDROID_NAMESPACE)) {
            have_namespace = true;
        } else if (type == APK_START_ELEMENT_TYPE && have_pool && header_size >= 36) {
            uint32_t name = apk_u32(data + offset + 20);
            uint16_t attribute_start = apk_u16(data + offset + 24);
            uint16_t attribute_size = apk_u16(data + offset + 26);
            uint16_t attribute_count = apk_u16(data + offset + 28);
            size_t attributes = offset + 16 + attribute_start;

            if (root_depth == 0) {
                if (!apk_string_equals(pool, pool_size, name, "manifest") ||
                    attribute_size < 20 || !apk_range_valid(attributes, (size_t)attribute_count * attribute_size, offset + chunk_size)) {
                    return false;
                }
                for (i = 0; i < attribute_count; i++) {
                    size_t attribute = attributes + (size_t)i * attribute_size;
                    uint32_t attribute_name = apk_u32(data + attribute + 4);
                    uint32_t attribute_value = apk_u32(data + attribute + 8);
                    if (apk_string_equals(pool, pool_size, attribute_name, "package") &&
                        apk_string_index_valid(pool, pool_size, attribute_value) &&
                        !apk_string_equals(pool, pool_size, attribute_value, "")) {
                        have_package = true;
                    }
                }
                have_manifest = true;
            }
            root_depth++;
        }
        offset += chunk_size;
    }
    return have_pool && have_namespace && have_manifest && have_package;
}

static bool apk_is_text_manifest(int fd)
{
    xmlTextReaderPtr reader = xmlReaderForFd(fd, "AndroidManifest.xml", NULL, CLAMAV_MIN_XMLREADER_FLAGS);
    bool valid = false;
    int read_status;

    if (reader == NULL) {
        return false;
    }
    while ((read_status = xmlTextReaderRead(reader)) == 1) {
        if (xmlTextReaderNodeType(reader) == XML_READER_TYPE_ELEMENT && xmlTextReaderDepth(reader) == 0) {
            xmlChar *package = xmlTextReaderGetAttribute(reader, BAD_CAST "package");
            const xmlChar *namespace = xmlTextReaderLookupNamespace(reader, BAD_CAST "android");
            valid = xmlStrEqual(xmlTextReaderConstLocalName(reader), BAD_CAST "manifest") &&
                    namespace != NULL && xmlStrEqual(namespace, BAD_CAST APK_ANDROID_NAMESPACE) &&
                    package != NULL && package[0] != '\0';
            xmlFree(package);
        }
    }
    xmlFreeTextReader(reader);
    return valid && read_status == 0;
}

static cl_error_t apk_manifest_callback(int fd, const char *filepath, cli_ctx *ctx, const char *name, uint32_t attributes)
{
    unsigned char header[8];
    struct stat statbuf;
    ssize_t bytes_read;

    UNUSEDPARAM(filepath);
    UNUSEDPARAM(ctx);
    UNUSEDPARAM(name);
    UNUSEDPARAM(attributes);
    if (fstat(fd, &statbuf) != 0 || statbuf.st_size <= 0 || (uint64_t)statbuf.st_size > APK_MANIFEST_MAX_SIZE) {
        return CL_SUCCESS;
    }
    bytes_read = pread(fd, header, sizeof(header), 0);
    if (bytes_read != (ssize_t)sizeof(header)) {
        return CL_SUCCESS;
    }
    if (header[0] == 0x03 && header[1] == 0x00 && header[2] == 0x08 && header[3] == 0x00) {
        unsigned char *data = malloc((size_t)statbuf.st_size);
        bool valid = false;
        if (data != NULL && pread(fd, data, (size_t)statbuf.st_size, 0) == statbuf.st_size) {
            valid = apk_is_binary_manifest(data, (size_t)statbuf.st_size);
        }
        free(data);
        return valid ? CL_VIRUS : CL_SUCCESS;
    }
    return apk_is_text_manifest(fd) ? CL_VIRUS : CL_SUCCESS;
}

bool cli_apk_filetype(cli_ctx *ctx)
{
    uint32_t local_header_offset;

    if (unzip_search_single(ctx, APK_MANIFEST_NAME, APK_MANIFEST_NAME_SIZE, &local_header_offset) != CL_VIRUS) {
        return false;
    }
    return unzip_single_internal(ctx, local_header_offset, apk_manifest_callback) == CL_VIRUS;
}