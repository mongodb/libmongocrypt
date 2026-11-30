/*
 * Copyright 2019-present MongoDB, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "fold.h"
#include "../mc-range-edge-generation-private.h" // For mc_count_leading_zeros_u64
#include "../mongocrypt-private.h"

static bool append_utf8_codepoint(bson_unichar_t codepoint, char **output_it, mongocrypt_status_t *status) {
    if (codepoint <= 0x7f /* max 1-byte codepoint */) {
        *(*output_it)++ = (char)codepoint;
    } else if (codepoint <= 0x7ff /* max 2-byte codepoint*/) {
        *(*output_it)++ = (char)((codepoint >> (6 * 1)) | 0xc0); // 2 leading 1s.
        *(*output_it)++ = (char)(((codepoint >> (6 * 0)) & 0x3f) | 0x80);
    } else if (codepoint <= 0xffff /* max 3-byte codepoint*/) {
        *(*output_it)++ = (char)((codepoint >> (6 * 2)) | 0xe0); // 3 leading 1s.
        *(*output_it)++ = (char)(((codepoint >> (6 * 1)) & 0x3f) | 0x80);
        *(*output_it)++ = (char)(((codepoint >> (6 * 0)) & 0x3f) | 0x80);
    } else {
        if (codepoint > 0x10FFFF) {
            CLIENT_ERR("append_utf8_codepoint: codepoint was out of range for UTF-8");
            return false;
        }
        *(*output_it)++ = (char)((codepoint >> (6 * 3)) | 0xf0); // 4 leading 1s.
        *(*output_it)++ = (char)(((codepoint >> (6 * 2)) & 0x3f) | 0x80);
        *(*output_it)++ = (char)(((codepoint >> (6 * 1)) & 0x3f) | 0x80);
        *(*output_it)++ = (char)(((codepoint >> (6 * 0)) & 0x3f) | 0x80);
    }
    return true;
}

// C translation of mongo::unicode::String::caseFoldAndStripDiacritics.
bool unicode_fold(const char *str,
                  size_t len,
                  unicode_fold_options_t options,
                  char **out_str,
                  size_t *out_len,
                  mongocrypt_status_t *status) {
    BSON_ASSERT_PARAM(str);
    BSON_ASSERT_PARAM(out_str);
    BSON_ASSERT_PARAM(out_len);
    BSON_ASSERT_PARAM(status);

    if (!(options & (kUnicodeFoldRemoveDiacritics | kUnicodeFoldToLower))) {
        CLIENT_ERR("unicode_fold: Either case or diacritic folding must be enabled");
        return false;
    }
    // Allocate space for possible growth. Folding characters may result in longer UTF-8 sequences.
    // 2x is an upper bound. With current fold maps, the largest growth is a 2-byte sequence mapping to a 3-byte
    // sequence.
    *out_str = bson_malloc(2 * len + 1);
    const char *input_it = str;
    const char *end_it = str + len;
    char *output_it = *out_str;
    while (input_it < end_it) {
        const uint8_t first_byte = (uint8_t)*input_it++;
        bson_unichar_t codepoint = 0;
        if (first_byte <= 0x7f) {
            // ASCII special case. Can use faster operations.
            if ((options & kUnicodeFoldToLower) && (first_byte >= 'A' && first_byte <= 'Z')) {
                codepoint = first_byte | 0x20; // Set the ascii lowercase bit on the character.
            } else {
                // ASCII has two pure diacritics that should be skipped, and no characters that
                // change when removing diacritics.
                if ((options & kUnicodeFoldRemoveDiacritics) && (first_byte == '^' || first_byte == '`')) {
                    continue;
                }
                codepoint = first_byte;
            }
        } else {
            // Multi-byte character
            size_t leading_ones = mc_count_leading_zeros_u64(~(((uint64_t)first_byte) << (64 - 8)));

            // Only checking enough to ensure that this code doesn't crash in the face of malformed
            // utf-8. We make no guarantees about what results will be returned in this case.
            if (!(leading_ones > 1 && leading_ones <= 4 && input_it + (leading_ones - 1) <= end_it)) {
                CLIENT_ERR("unicode_fold: Text contains invalid UTF-8");
                bson_free(*out_str);
                return false;
            }

            codepoint = (bson_unichar_t)(first_byte & (0xff >> leading_ones)); // mask off the size indicator.
            for (size_t sub_byte_index = 1; sub_byte_index < leading_ones; sub_byte_index++) {
                const uint8_t sub_byte = (uint8_t)*input_it++;
                codepoint <<= 6;
                codepoint |= sub_byte & 0x3f; // mask off continuation bits.
            }

            if (options & kUnicodeFoldToLower) {
                bson_unichar_t new_cp = unicode_codepoint_to_lower(codepoint);
                codepoint = new_cp;
            }

            if ((options & kUnicodeFoldRemoveDiacritics)) {
                codepoint = unicode_codepoint_remove_diacritics(codepoint);
                if (!codepoint) {
                    continue; // codepoint is a pure diacritic.
                }
            }
        }

        if (!append_utf8_codepoint(codepoint, &output_it, status)) {
            bson_free(*out_str);
            return false;
        }
    }

    // Null terminate
    *output_it = '\0';
    *out_len = (size_t)(output_it - *out_str);
    return true;
}
