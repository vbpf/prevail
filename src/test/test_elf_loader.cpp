// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#include <algorithm>

#include <array>
#include <bit>
#include <catch2/catch_all.hpp>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <boost/endian/conversion.hpp>
#include <elfio/elfio.hpp>
#include <gsl/narrow>
#include <libbtf/btf_map.h>
#include <libbtf/btf_type_data.h>

#include "config.hpp"
#include "ebpf_verifier.hpp"
#include "io/elf_loader.hpp"
#include "io/elf_reader.hpp"
#include "platform.hpp"

using namespace prevail;

namespace {

std::vector<uint8_t> read_file_bytes(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Failed to open test input: " + path.string());
    }
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

void write_file_bytes(const std::filesystem::path& path, const std::vector<uint8_t>& bytes) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) {
        throw std::runtime_error("Failed to open test output: " + path.string());
    }
    file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    if (!file) {
        throw std::runtime_error("Failed to write mutated test input: " + path.string());
    }
}

template <std::unsigned_integral T>
T read_uint(const std::vector<uint8_t>& bytes, const size_t offset, const bool little_endian) {
    if (offset + sizeof(T) > bytes.size()) {
        throw std::runtime_error("integer read out of bounds");
    }

    T encoded{};
    std::memcpy(&encoded, bytes.data() + offset, sizeof(encoded));
    return little_endian ? boost::endian::little_to_native(encoded) : boost::endian::big_to_native(encoded);
}

template <std::unsigned_integral T>
void write_uint(std::vector<uint8_t>& bytes, const size_t offset, const T value, const bool little_endian) {
    if (offset + sizeof(T) > bytes.size()) {
        throw std::runtime_error("integer write out of bounds");
    }

    const T encoded = little_endian ? boost::endian::native_to_little(value) : boost::endian::native_to_big(value);
    std::memcpy(bytes.data() + offset, &encoded, sizeof(encoded));
}

uint32_t read_u32_le(const std::vector<uint8_t>& bytes, const size_t offset) {
    return read_uint<uint32_t>(bytes, offset, true);
}

uint64_t read_u64_le(const std::vector<uint8_t>& bytes, const size_t offset) {
    return read_uint<uint64_t>(bytes, offset, true);
}

void write_u16_le(std::vector<uint8_t>& bytes, const size_t offset, const uint16_t value) {
    write_uint<uint16_t>(bytes, offset, value, true);
}

void write_u32_le(std::vector<uint8_t>& bytes, const size_t offset, const uint32_t value) {
    write_uint<uint32_t>(bytes, offset, value, true);
}

void write_u64_le(std::vector<uint8_t>& bytes, const size_t offset, const uint64_t value) {
    write_uint<uint64_t>(bytes, offset, value, true);
}

unsigned char get_elf_class(const std::vector<uint8_t>& bytes) {
    if (bytes.size() <= ELFIO::EI_CLASS) {
        throw std::runtime_error("ELF header is truncated");
    }
    if (bytes[ELFIO::EI_CLASS] != ELFIO::ELFCLASS32 && bytes[ELFIO::EI_CLASS] != ELFIO::ELFCLASS64) {
        throw std::runtime_error("Unexpected ELF class");
    }
    return bytes[ELFIO::EI_CLASS];
}

bool is_little_endian_elf(const std::vector<uint8_t>& bytes) {
    if (bytes.size() <= ELFIO::EI_DATA) {
        throw std::runtime_error("ELF header is truncated");
    }
    if (bytes[ELFIO::EI_DATA] == ELFIO::ELFDATA2LSB) {
        return true;
    }
    if (bytes[ELFIO::EI_DATA] == ELFIO::ELFDATA2MSB) {
        return false;
    }
    throw std::runtime_error("Unexpected ELF data encoding");
}

uint32_t read_elf_u32(const std::vector<uint8_t>& bytes, const size_t offset) {
    return read_uint<uint32_t>(bytes, offset, is_little_endian_elf(bytes));
}

uint64_t read_elf_u64(const std::vector<uint8_t>& bytes, const size_t offset) {
    return read_uint<uint64_t>(bytes, offset, is_little_endian_elf(bytes));
}

void write_elf_u16(std::vector<uint8_t>& bytes, const size_t offset, const uint16_t value) {
    write_uint<uint16_t>(bytes, offset, value, is_little_endian_elf(bytes));
}

void write_elf_u32(std::vector<uint8_t>& bytes, const size_t offset, const uint32_t value) {
    write_uint<uint32_t>(bytes, offset, value, is_little_endian_elf(bytes));
}

void write_elf_u64(std::vector<uint8_t>& bytes, const size_t offset, const uint64_t value) {
    write_uint<uint64_t>(bytes, offset, value, is_little_endian_elf(bytes));
}

class TempElfFile {
  public:
    TempElfFile(const std::filesystem::path& source, const std::string_view tag) {
        const auto temp_dir = std::filesystem::temp_directory_path();
        const auto seed = std::random_device{}();
        for (size_t attempt = 0; attempt < 4096; ++attempt) {
            path_ = temp_dir /
                    ("prevail-" + std::string(tag) + "-" + std::to_string(seed) + "-" + std::to_string(attempt) + ".o");
            if (std::filesystem::exists(path_)) {
                continue;
            }
            std::filesystem::copy_file(source, path_);
            return;
        }
        throw std::runtime_error("Failed to create temporary ELF copy");
    }

    ~TempElfFile() {
        std::error_code ec;
        std::filesystem::remove(path_, ec);
    }

    TempElfFile(const TempElfFile&) = delete;
    TempElfFile& operator=(const TempElfFile&) = delete;

    const std::filesystem::path& path() const { return path_; }

  private:
    std::filesystem::path path_;
};

std::optional<KsymBtfId> resolve_no_ksym_symbols(const std::string&) { return std::nullopt; }

size_t get_program_type_calls = 0;

EbpfProgramType counting_get_program_type(const std::string& section, const std::string& path) {
    ++get_program_type_calls;
    return g_ebpf_platform_linux.get_program_type(section, path);
}

struct SectionHeaderInfo {
    unsigned char elf_class;
    size_t section_header_offset;
};

SectionHeaderInfo get_section_header_info(const std::filesystem::path& path, const std::string& section_name) {
    ELFIO::elfio reader;
    if (!reader.load(path.string())) {
        throw std::runtime_error("Failed to parse test ELF copy: " + path.string());
    }

    const auto* section = reader.sections[section_name];
    if (!section) {
        throw std::runtime_error("Section not found in test ELF copy: " + section_name);
    }

    return {
        .elf_class = reader.get_class(),
        .section_header_offset =
            static_cast<size_t>(reader.get_sections_offset()) +
            static_cast<size_t>(section->get_index()) * static_cast<size_t>(reader.get_section_entry_size()),
    };
}

void patch_machine(const std::filesystem::path& path, const uint16_t machine) {
    auto bytes = read_file_bytes(path);
    if (bytes.size() < offsetof(ELFIO::Elf32_Ehdr, e_machine) + sizeof(machine)) {
        throw std::runtime_error("ELF header is truncated");
    }
    // e_machine field in ELF header (both 32-bit and 64-bit).
    write_u16_le(bytes, offsetof(ELFIO::Elf32_Ehdr, e_machine), machine);
    write_file_bytes(path, bytes);
}

void patch_elf_data_encoding(const std::filesystem::path& path, const unsigned char encoding) {
    auto bytes = read_file_bytes(path);
    if (bytes.size() <= ELFIO::EI_DATA) {
        throw std::runtime_error("ELF header is truncated");
    }
    if (encoding != ELFIO::ELFDATA2LSB && encoding != ELFIO::ELFDATA2MSB) {
        throw std::runtime_error("Unexpected ELF data encoding");
    }
    bytes[ELFIO::EI_DATA] = encoding;
    write_file_bytes(path, bytes);
}

void patch_section_table_offset(const std::filesystem::path& path, const uint64_t offset) {
    auto bytes = read_file_bytes(path);
    const unsigned char elf_class = get_elf_class(bytes);
    if (elf_class == ELFIO::ELFCLASS32) {
        write_elf_u32(bytes, offsetof(ELFIO::Elf32_Ehdr, e_shoff), gsl::narrow<uint32_t>(offset));
    } else if (elf_class == ELFIO::ELFCLASS64) {
        write_elf_u64(bytes, offsetof(ELFIO::Elf64_Ehdr, e_shoff), offset);
    } else {
        throw std::runtime_error("Unexpected ELF class");
    }
    write_file_bytes(path, bytes);
}

void patch_section_table_entry_size(const std::filesystem::path& path, const uint16_t entry_size) {
    auto bytes = read_file_bytes(path);
    const unsigned char elf_class = get_elf_class(bytes);
    if (elf_class == ELFIO::ELFCLASS32) {
        write_elf_u16(bytes, offsetof(ELFIO::Elf32_Ehdr, e_shentsize), entry_size);
    } else if (elf_class == ELFIO::ELFCLASS64) {
        write_elf_u16(bytes, offsetof(ELFIO::Elf64_Ehdr, e_shentsize), entry_size);
    } else {
        throw std::runtime_error("Unexpected ELF class");
    }
    write_file_bytes(path, bytes);
}

void patch_section_table_count(const std::filesystem::path& path, const uint16_t count) {
    auto bytes = read_file_bytes(path);
    const unsigned char elf_class = get_elf_class(bytes);
    if (elf_class == ELFIO::ELFCLASS32) {
        write_elf_u16(bytes, offsetof(ELFIO::Elf32_Ehdr, e_shnum), count);
    } else if (elf_class == ELFIO::ELFCLASS64) {
        write_elf_u16(bytes, offsetof(ELFIO::Elf64_Ehdr, e_shnum), count);
    } else {
        throw std::runtime_error("Unexpected ELF class");
    }
    write_file_bytes(path, bytes);
}

void patch_program_header_count(const std::filesystem::path& path, const uint16_t count) {
    auto bytes = read_file_bytes(path);
    const unsigned char elf_class = get_elf_class(bytes);
    if (elf_class == ELFIO::ELFCLASS32) {
        write_elf_u16(bytes, offsetof(ELFIO::Elf32_Ehdr, e_phnum), count);
    } else if (elf_class == ELFIO::ELFCLASS64) {
        write_elf_u16(bytes, offsetof(ELFIO::Elf64_Ehdr, e_phnum), count);
    } else {
        throw std::runtime_error("Unexpected ELF class");
    }
    write_file_bytes(path, bytes);
}

size_t get_section_table_offset_from_header(const std::vector<uint8_t>& bytes) {
    const unsigned char elf_class = get_elf_class(bytes);
    if (elf_class == ELFIO::ELFCLASS32) {
        return read_elf_u32(bytes, offsetof(ELFIO::Elf32_Ehdr, e_shoff));
    }
    if (elf_class == ELFIO::ELFCLASS64) {
        return gsl::narrow<size_t>(read_elf_u64(bytes, offsetof(ELFIO::Elf64_Ehdr, e_shoff)));
    }
    throw std::runtime_error("Unexpected ELF class");
}

void patch_null_section_size(const std::filesystem::path& path, const uint64_t size) {
    auto bytes = read_file_bytes(path);
    const size_t section_table_offset = get_section_table_offset_from_header(bytes);
    const unsigned char elf_class = get_elf_class(bytes);
    if (elf_class == ELFIO::ELFCLASS32) {
        write_elf_u32(bytes, section_table_offset + offsetof(ELFIO::Elf32_Shdr, sh_size), gsl::narrow<uint32_t>(size));
    } else if (elf_class == ELFIO::ELFCLASS64) {
        write_elf_u64(bytes, section_table_offset + offsetof(ELFIO::Elf64_Shdr, sh_size), size);
    } else {
        throw std::runtime_error("Unexpected ELF class");
    }
    write_file_bytes(path, bytes);
}

void patch_section_offset(const std::filesystem::path& path, const std::string& section_name, const uint64_t offset) {
    const auto info = get_section_header_info(path, section_name);
    auto bytes = read_file_bytes(path);
    if (info.elf_class == ELFIO::ELFCLASS32) {
        write_u32_le(bytes, info.section_header_offset + offsetof(ELFIO::Elf32_Shdr, sh_offset),
                     gsl::narrow<uint32_t>(offset));
    } else if (info.elf_class == ELFIO::ELFCLASS64) {
        write_u64_le(bytes, info.section_header_offset + offsetof(ELFIO::Elf64_Shdr, sh_offset), offset);
    } else {
        throw std::runtime_error("Unexpected ELF class");
    }
    write_file_bytes(path, bytes);
}

void patch_section_size(const std::filesystem::path& path, const std::string& section_name, const uint64_t size) {
    const auto info = get_section_header_info(path, section_name);
    auto bytes = read_file_bytes(path);
    if (info.elf_class == ELFIO::ELFCLASS32) {
        write_u32_le(bytes, info.section_header_offset + offsetof(ELFIO::Elf32_Shdr, sh_size),
                     gsl::narrow<uint32_t>(size));
    } else if (info.elf_class == ELFIO::ELFCLASS64) {
        write_u64_le(bytes, info.section_header_offset + offsetof(ELFIO::Elf64_Shdr, sh_size), size);
    } else {
        throw std::runtime_error("Unexpected ELF class");
    }
    write_file_bytes(path, bytes);
}

void patch_section_entry_size(const std::filesystem::path& path, const std::string& section_name,
                              const uint64_t entry_size) {
    const auto info = get_section_header_info(path, section_name);
    auto bytes = read_file_bytes(path);
    if (info.elf_class == ELFIO::ELFCLASS32) {
        write_u32_le(bytes, info.section_header_offset + offsetof(ELFIO::Elf32_Shdr, sh_entsize),
                     gsl::narrow<uint32_t>(entry_size));
    } else if (info.elf_class == ELFIO::ELFCLASS64) {
        write_u64_le(bytes, info.section_header_offset + offsetof(ELFIO::Elf64_Shdr, sh_entsize), entry_size);
    } else {
        throw std::runtime_error("Unexpected ELF class");
    }
    write_file_bytes(path, bytes);
}

struct RelocationSectionInfo {
    unsigned char elf_class;
    ELFIO::Elf_Word section_type;
    size_t section_offset;
    size_t section_size;
    size_t entry_size;
};

RelocationSectionInfo get_relocation_section_info(const std::filesystem::path& path, const std::string& section_name) {
    ELFIO::elfio reader;
    if (!reader.load(path.string())) {
        throw std::runtime_error("Failed to parse test ELF copy: " + path.string());
    }

    const auto* section = reader.sections[section_name];
    if (!section) {
        throw std::runtime_error("Relocation section not found in test ELF copy: " + section_name);
    }
    if (section->get_type() != ELFIO::SHT_REL && section->get_type() != ELFIO::SHT_RELA) {
        throw std::runtime_error("Section is not a relocation section: " + section_name);
    }
    if (section->get_entry_size() == 0 || section->get_size() < section->get_entry_size()) {
        throw std::runtime_error("Relocation section has no entries: " + section_name);
    }

    return {
        .elf_class = reader.get_class(),
        .section_type = section->get_type(),
        .section_offset = static_cast<size_t>(section->get_offset()),
        .section_size = static_cast<size_t>(section->get_size()),
        .entry_size = static_cast<size_t>(section->get_entry_size()),
    };
}

void patch_first_core_access_string_offset(const std::filesystem::path& path, const uint32_t new_offset) {
    ELFIO::elfio reader;
    if (!reader.load(path.string())) {
        throw std::runtime_error("Failed to parse test ELF copy: " + path.string());
    }
    const auto* btf_ext = reader.sections[".BTF.ext"];
    if (!btf_ext) {
        throw std::runtime_error("Section .BTF.ext not found in test ELF copy");
    }

    auto bytes = read_file_bytes(path);
    const size_t section_offset = static_cast<size_t>(btf_ext->get_offset());
    const size_t section_size = static_cast<size_t>(btf_ext->get_size());
    if (section_offset > bytes.size() || section_size > bytes.size() - section_offset) {
        throw std::runtime_error(".BTF.ext section out of file bounds in test ELF copy");
    }

    const size_t ext_base = section_offset;
    const uint32_t hdr_len = read_u32_le(bytes, ext_base + 4);
    const uint32_t core_relo_off = read_u32_le(bytes, ext_base + 24);
    const uint32_t core_relo_len = read_u32_le(bytes, ext_base + 28);
    const size_t core_start = ext_base + static_cast<size_t>(hdr_len) + static_cast<size_t>(core_relo_off);
    const size_t core_end = core_start + static_cast<size_t>(core_relo_len);

    if (core_start > ext_base + section_size || core_end > ext_base + section_size || core_end < core_start) {
        throw std::runtime_error("Invalid core_relo bounds in test ELF copy");
    }
    if (core_end - core_start < sizeof(uint32_t)) {
        throw std::runtime_error("core_relo subsection is truncated in test ELF copy");
    }

    const uint32_t record_size = read_u32_le(bytes, core_start);
    size_t cursor = core_start + sizeof(uint32_t);
    bool patched = false;
    while (cursor + 8 <= core_end) {
        const uint32_t num_info = read_u32_le(bytes, cursor + 4);
        cursor += 8;
        const size_t records_size = static_cast<size_t>(num_info) * static_cast<size_t>(record_size);
        if (records_size > core_end - cursor) {
            throw std::runtime_error("Invalid CO-RE records bounds in test ELF copy");
        }

        if (num_info > 0) {
            // bpf_core_relo.access_str_off is the third u32 field in a relocation record.
            write_u32_le(bytes, cursor + 8, new_offset);
            patched = true;
            break;
        }

        cursor += records_size;
    }

    if (!patched) {
        throw std::runtime_error("No CO-RE relocation records found in test ELF copy");
    }

    write_file_bytes(path, bytes);
}

// Rewrites, in place in the .BTF string table, the access string of the CO-RE relocation
// record targeting instruction byte offset insn_off. The new string must not be longer than
// the old one; the remainder of the old string is NUL-padded.
void patch_core_access_string(const std::filesystem::path& path, const uint32_t insn_off,
                              const std::string_view new_access_string) {
    ELFIO::elfio reader;
    if (!reader.load(path.string())) {
        throw std::runtime_error("Failed to parse test ELF copy: " + path.string());
    }
    const auto* btf = reader.sections[".BTF"];
    const auto* btf_ext = reader.sections[".BTF.ext"];
    if (!btf || !btf_ext) {
        throw std::runtime_error("Section .BTF or .BTF.ext not found in test ELF copy");
    }

    auto bytes = read_file_bytes(path);
    const size_t btf_base = static_cast<size_t>(btf->get_offset());
    const uint32_t btf_hdr_len = read_u32_le(bytes, btf_base + 4);
    const uint32_t btf_str_off = read_u32_le(bytes, btf_base + 16);
    const uint32_t btf_str_len = read_u32_le(bytes, btf_base + 20);
    const size_t strings_start = btf_base + static_cast<size_t>(btf_hdr_len) + static_cast<size_t>(btf_str_off);
    if (strings_start > bytes.size() || btf_str_len > bytes.size() - strings_start) {
        throw std::runtime_error(".BTF string table out of file bounds in test ELF copy");
    }

    const size_t ext_base = static_cast<size_t>(btf_ext->get_offset());
    const uint32_t hdr_len = read_u32_le(bytes, ext_base + 4);
    const uint32_t core_relo_off = read_u32_le(bytes, ext_base + 24);
    const uint32_t core_relo_len = read_u32_le(bytes, ext_base + 28);
    const size_t core_start = ext_base + static_cast<size_t>(hdr_len) + static_cast<size_t>(core_relo_off);
    const size_t core_end = core_start + static_cast<size_t>(core_relo_len);
    if (core_end > bytes.size() || core_end < core_start || core_end - core_start < sizeof(uint32_t)) {
        throw std::runtime_error("Invalid core_relo bounds in test ELF copy");
    }

    const uint32_t record_size = read_u32_le(bytes, core_start);
    size_t cursor = core_start + sizeof(uint32_t);
    while (cursor + 8 <= core_end) {
        const uint32_t num_info = read_u32_le(bytes, cursor + 4);
        cursor += 8;
        const size_t records_size = static_cast<size_t>(num_info) * static_cast<size_t>(record_size);
        if (records_size > core_end - cursor) {
            throw std::runtime_error("Invalid CO-RE records bounds in test ELF copy");
        }

        for (uint32_t i = 0; i < num_info; ++i) {
            const size_t record = cursor + static_cast<size_t>(i) * record_size;
            if (read_u32_le(bytes, record) != insn_off) {
                continue;
            }
            // bpf_core_relo.access_str_off is the third u32 field in a relocation record.
            const uint32_t access_str_off = read_u32_le(bytes, record + 8);
            if (access_str_off >= btf_str_len) {
                throw std::runtime_error("CO-RE access string offset out of bounds in test ELF copy");
            }
            const size_t str_start = strings_start + access_str_off;
            const auto str_begin = bytes.begin() + static_cast<std::ptrdiff_t>(str_start);
            const auto strings_end = bytes.begin() + static_cast<std::ptrdiff_t>(strings_start + btf_str_len);
            const auto str_end = std::find(str_begin, strings_end, uint8_t{0});
            const size_t old_length = static_cast<size_t>(str_end - str_begin);
            if (new_access_string.size() > old_length) {
                throw std::runtime_error("Replacement CO-RE access string is longer than the original");
            }
            std::memset(bytes.data() + str_start, 0, old_length);
            std::memcpy(bytes.data() + str_start, new_access_string.data(), new_access_string.size());
            write_file_bytes(path, bytes);
            return;
        }

        cursor += records_size;
    }

    throw std::runtime_error("No CO-RE relocation record for instruction offset " + std::to_string(insn_off));
}

void patch_first_relocation_symbol_index(const std::filesystem::path& path, const std::string& section_name,
                                         const uint32_t new_symbol_index) {
    const auto info = get_relocation_section_info(path, section_name);
    auto bytes = read_file_bytes(path);
    const size_t entry_offset = info.section_offset;
    if (entry_offset + info.entry_size > bytes.size()) {
        throw std::runtime_error("Relocation entry out of bounds in test ELF copy");
    }

    if (info.elf_class == ELFIO::ELFCLASS64) {
        constexpr size_t r_info_offset = offsetof(ELFIO::Elf64_Rel, r_info);
        const auto old_info = read_u64_le(bytes, entry_offset + r_info_offset);
        const uint64_t new_info = (static_cast<uint64_t>(new_symbol_index) << 32U) | (old_info & 0xffffffffULL);
        write_u64_le(bytes, entry_offset + r_info_offset, new_info);
    } else if (info.elf_class == ELFIO::ELFCLASS32) {
        constexpr size_t r_info_offset = offsetof(ELFIO::Elf32_Rel, r_info);
        const auto old_info = read_u32_le(bytes, entry_offset + r_info_offset);
        const uint32_t new_info = (new_symbol_index << 8U) | (old_info & 0xffU);
        write_u32_le(bytes, entry_offset + r_info_offset, new_info);
    } else {
        throw std::runtime_error("Unexpected ELF class");
    }

    write_file_bytes(path, bytes);
}

void patch_first_relocation_type(const std::filesystem::path& path, const std::string& section_name,
                                 const uint32_t new_relocation_type) {
    const auto info = get_relocation_section_info(path, section_name);
    auto bytes = read_file_bytes(path);
    const size_t entry_offset = info.section_offset;
    if (entry_offset + info.entry_size > bytes.size()) {
        throw std::runtime_error("Relocation entry out of bounds in test ELF copy");
    }

    if (info.elf_class == ELFIO::ELFCLASS64) {
        constexpr size_t r_info_offset = offsetof(ELFIO::Elf64_Rel, r_info);
        const auto old_info = read_u64_le(bytes, entry_offset + r_info_offset);
        const uint64_t new_info = (old_info & 0xffffffff00000000ULL) | static_cast<uint64_t>(new_relocation_type);
        write_u64_le(bytes, entry_offset + r_info_offset, new_info);
    } else if (info.elf_class == ELFIO::ELFCLASS32) {
        constexpr size_t r_info_offset = offsetof(ELFIO::Elf32_Rel, r_info);
        const auto old_info = read_u32_le(bytes, entry_offset + r_info_offset);
        const uint32_t new_info = (old_info & 0xffffff00U) | (new_relocation_type & 0xffU);
        write_u32_le(bytes, entry_offset + r_info_offset, new_info);
    } else {
        throw std::runtime_error("Unexpected ELF class");
    }

    write_file_bytes(path, bytes);
}

// Build an ELF in memory so these tests do not depend on a BPF compiler or
// generated binary fixtures. Relocate a u64 load using local BTF.
std::vector<RawProgram> load_core_array_access(const libbtf::btf_type_data& types, const uint32_t root_type,
                                               const std::string& access) {
    ELFIO::elfio writer;
    writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
    writer.set_type(ELFIO::ET_REL);
    writer.set_machine(ELFIO::EM_BPF);
    auto* text = writer.sections.add("socket");
    text->set_type(ELFIO::SHT_PROGBITS);
    text->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
    text->set_addr_align(8);
    const uint8_t instructions[] = {0x79, 0x10, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0};
    text->set_data(reinterpret_cast<const char*>(instructions), sizeof(instructions));
    auto* strings = writer.sections.add(".strtab");
    strings->set_type(ELFIO::SHT_STRTAB);
    ELFIO::string_section_accessor string_writer(strings);
    auto* symbols = writer.sections.add(".symtab");
    symbols->set_type(ELFIO::SHT_SYMTAB);
    symbols->set_addr_align(8);
    symbols->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
    symbols->set_link(strings->get_index());
    symbols->set_info(1);
    ELFIO::symbol_section_accessor symbol_writer(writer, symbols);
    symbol_writer.add_symbol(string_writer, "array_access", 0, sizeof(instructions), ELFIO::STB_GLOBAL, ELFIO::STT_FUNC,
                             0, text->get_index());

    const auto encoded_types = types.to_bytes();
    std::vector<uint8_t> btf(encoded_types.size());
    std::memcpy(btf.data(), encoded_types.data(), encoded_types.size());
    const uint32_t section_name = read_u32_le(btf, 20); // btf_header.str_len
    const std::string extra_strings = std::string{"socket"} + '\0' + access + '\0';
    btf.insert(btf.end(), extra_strings.begin(), extra_strings.end());
    write_u32_le(btf, 20, section_name + gsl::narrow<uint32_t>(extra_strings.size()));
    auto* btf_section = writer.sections.add(".BTF");
    btf_section->set_type(ELFIO::SHT_PROGBITS);
    btf_section->set_data(reinterpret_cast<const char*>(btf.data()), btf.size());

    // 32-byte BTF.ext header, record size, section descriptor, one FIELD_BYTE_OFFSET relocation.
    std::vector<uint8_t> ext(60);
    write_u16_le(ext, 0, 0xeb9f);
    ext[2] = 1;
    write_u32_le(ext, 4, 32);
    write_u32_le(ext, 28, 28);
    write_u32_le(ext, 32, 16);
    write_u32_le(ext, 36, section_name);
    write_u32_le(ext, 40, 1);
    write_u32_le(ext, 48, root_type);
    write_u32_le(ext, 52, section_name + 7);
    auto* ext_section = writer.sections.add(".BTF.ext");
    ext_section->set_type(ELFIO::SHT_PROGBITS);
    ext_section->set_data(reinterpret_cast<const char*>(ext.data()), ext.size());

    std::ostringstream output;
    writer.save(output);
    std::istringstream input(output.str());
    return read_elf(input, "core-array-memory", "socket", "", {}, &g_ebpf_platform_linux);
}

} // namespace

#define FAIL_LOAD_ELF_BASE(test_name, dirname, filename, sectionname)                                                  \
    TEST_CASE(test_name, "[elf]") {                                                                                    \
        REQUIRE_THROWS_AS(                                                                                             \
            ([&]() {                                                                                                   \
                ElfObject{"ebpf-samples/" dirname "/" filename, {}, &g_ebpf_platform_linux}.get_programs(sectionname); \
            }()),                                                                                                      \
            std::runtime_error);                                                                                       \
    }

#define FAIL_LOAD_ELF(dirname, filename, sectionname) \
    FAIL_LOAD_ELF_BASE("Try loading nonexisting program: " dirname "/" filename, dirname, filename, sectionname)

// Like FAIL_LOAD_ELF, but includes sectionname in the test name to avoid collisions
// when multiple sections of the same file fail to load.
#define FAIL_LOAD_ELF_SECTION(dirname, filename, sectionname) \
    FAIL_LOAD_ELF_BASE("Try loading bad section: " dirname "/" filename " " sectionname, dirname, filename, sectionname)

#define LOAD_ELF_SECTION(dirname, filename, sectionname)                                                           \
    TEST_CASE("Try loading section: " dirname "/" filename " " sectionname, "[elf]") {                             \
        const auto progs =                                                                                         \
            ElfObject{"ebpf-samples/" dirname "/" filename, {}, &g_ebpf_platform_linux}.get_programs(sectionname); \
        REQUIRE_FALSE(progs.empty());                                                                              \
    }

// Intentional loader failures.
FAIL_LOAD_ELF("cilium", "not-found.o", "2/1")
FAIL_LOAD_ELF("cilium", "bpf_lxc.o", "not-found")
FAIL_LOAD_ELF("invalid", "badsymsize.o", "xdp_redirect_map")
// badrelo.o declares a BTF map whose value type has size 0 (`__uint(value, 0)`), so its BTF map
// definitions can't be decoded. There is no fallback to the .maps section bytes: the load fails.
FAIL_LOAD_ELF_SECTION("build", "badrelo.o", ".text")

// Calls of functions that the object only declares, some of them weak: nothing is known of what they would run.
FAIL_LOAD_ELF_SECTION("cilium-ebpf", "errors-el.elf", "socket")
FAIL_LOAD_ELF_SECTION("cilium-ebpf", "fwd_decl-el.elf", "socket")
FAIL_LOAD_ELF_SECTION("cilium-ebpf", "kfunc-el.elf", "tp_btf/task_newtask")
FAIL_LOAD_ELF_SECTION("cilium-ebpf", "linked1-el.elf", "socket")
FAIL_LOAD_ELF_SECTION("cilium-ebpf", "linked2-el.elf", "socket")

// Sections that used to be loader failures and now load successfully (verification may still reject later).
LOAD_ELF_SECTION("linux-selftests", "bpf_cubic.o", "struct_ops")
LOAD_ELF_SECTION("linux-selftests", "bpf_dctcp.o", "struct_ops")
LOAD_ELF_SECTION("linux-selftests", "map_ptr_kern.o", "cgroup_skb/egress")
LOAD_ELF_SECTION("cilium-ebpf", "invalid-kfunc-el.elf", "tc")
LOAD_ELF_SECTION("cilium-ebpf", "kfunc-el.elf", "tc")
LOAD_ELF_SECTION("cilium-ebpf", "kfunc-el.elf", "fentry/bpf_fentry_test2")
LOAD_ELF_SECTION("cilium-ebpf", "kfunc-kmod-el.elf", "tc")
LOAD_ELF_SECTION("cilium-ebpf", "ksym-el.elf", "socket")
LOAD_ELF_SECTION("cilium-ebpf", "linked-el.elf", "socket")
LOAD_ELF_SECTION("cilium-ebpf", "loader-el.elf", "xdp")
LOAD_ELF_SECTION("cilium-ebpf", "loader-el.elf", "socket/2")
LOAD_ELF_SECTION("cilium-ebpf", "loader-clang-14-el.elf", "xdp")
LOAD_ELF_SECTION("cilium-ebpf", "loader-clang-14-el.elf", "socket/2")
LOAD_ELF_SECTION("cilium-ebpf", "loader-clang-17-el.elf", "xdp")
LOAD_ELF_SECTION("cilium-ebpf", "loader-clang-17-el.elf", "socket/2")
LOAD_ELF_SECTION("cilium-ebpf", "loader-clang-20-el.elf", "xdp")
LOAD_ELF_SECTION("cilium-ebpf", "loader-clang-20-el.elf", "socket/2")
LOAD_ELF_SECTION("cilium-ebpf", "loader_nobtf-el.elf", "socket/2")

TEST_CASE("CO-RE relocations are parsed from .BTF.ext core_relo subsection", "[elf][core]") {

    constexpr auto fentry_path = "ebpf-samples/cilium-examples/tcprtt_bpf_bpfel.o";
    constexpr auto fentry_section = "fentry/tcp_close";
    ElfObject fentry_elf{fentry_path, {}, &g_ebpf_platform_linux};
    const auto& fentry_progs = fentry_elf.get_programs(fentry_section);
    REQUIRE(fentry_progs.size() == 1);
    REQUIRE(fentry_progs[0].core_relocation_count > 0);

    constexpr auto sockops_path = "ebpf-samples/cilium-examples/tcprtt_sockops_bpf_bpfel.o";
    constexpr auto sockops_section = "sockops";
    ElfObject sockops_elf{sockops_path, {}, &g_ebpf_platform_linux};
    const auto& sockops_progs = sockops_elf.get_programs(sockops_section);
    REQUIRE(sockops_progs.size() == 1);
    REQUIRE(sockops_progs[0].core_relocation_count > 0);
}

TEST_CASE("ELF loader rejects non-BPF e_machine", "[elf][hardening]") {

    TempElfFile elf{"ebpf-samples/build/twomaps.o", "bad-machine"};
    patch_machine(elf.path(), ELFIO::EM_X86_64);

    REQUIRE_THROWS_WITH((ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(".text")),
                        Catch::Matchers::ContainsSubstring("Unsupported ELF machine"));
}

// Instructions are copied out of their section in host byte order, so an object of the
// other byte order must be rejected rather than verified as a different program.
TEST_CASE("ELF loader rejects objects of non-host byte order", "[elf][hardening]") {

    constexpr bool host_is_little_endian = std::endian::native == std::endian::little;

    ELFIO::elfio writer;
    writer.create(ELFIO::ELFCLASS64, host_is_little_endian ? ELFIO::ELFDATA2MSB : ELFIO::ELFDATA2LSB);
    writer.set_os_abi(ELFIO::ELFOSABI_NONE);
    writer.set_type(ELFIO::ET_REL);
    writer.set_machine(ELFIO::EM_BPF);

    // "*(u64 *)(r10 - 1793) = r10; r0 = 0; exit" in the object's byte order.
    // Byte-swapped, the store offset 0xf8ff reads as 0xfff8, i.e. a valid r10 - 8.
    ELFIO::section* text_sec = writer.sections.add(".text");
    text_sec->set_type(ELFIO::SHT_PROGBITS);
    text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
    text_sec->set_addr_align(8);
    const uint8_t off0 = host_is_little_endian ? 0xf8 : 0xff;
    const uint8_t off1 = host_is_little_endian ? 0xff : 0xf8;
    const uint8_t insts[] = {0x7b, 0xaa, off0, off1, 0, 0, 0, 0, 0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0};
    text_sec->set_data(reinterpret_cast<const char*>(insts), sizeof(insts));

    ELFIO::section* str_sec = writer.sections.add(".strtab");
    str_sec->set_type(ELFIO::SHT_STRTAB);
    ELFIO::string_section_accessor str_writer(str_sec);

    ELFIO::section* sym_sec = writer.sections.add(".symtab");
    sym_sec->set_type(ELFIO::SHT_SYMTAB);
    sym_sec->set_addr_align(8);
    sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
    sym_sec->set_link(str_sec->get_index());
    sym_sec->set_info(1); // First global symbol index.
    ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);
    sym_writer.add_symbol(str_writer, "prog", 0, sizeof(insts), ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                          text_sec->get_index());

    std::ostringstream out_stream;
    writer.save(out_stream);
    std::istringstream in_stream(out_stream.str());

    VerifierOptions options{};
    REQUIRE_THROWS_WITH(read_elf(in_stream, "memory", ".text", "", options, &g_ebpf_platform_linux),
                        Catch::Matchers::ContainsSubstring("Unsupported ELF byte order"));
}

TEST_CASE("ELF loader accepts valid section header table metadata", "[elf][hardening]") {

    TempElfFile elf{"ebpf-samples/build/twomaps.o", "good-section-table"};

    const auto programs = ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(".text");
    REQUIRE_FALSE(programs.empty());
}

TEST_CASE("ELF loader rejects out-of-range section header table", "[elf][hardening]") {

    TempElfFile elf{"ebpf-samples/build/twomaps.o", "bad-section-table"};
    patch_section_table_offset(elf.path(), std::numeric_limits<uint64_t>::max());

    REQUIRE_THROWS_WITH((ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(".text")),
                        Catch::Matchers::ContainsSubstring("section header table"));
}

TEST_CASE("ELF loader rejects undersized section header entries", "[elf][hardening]") {

    TempElfFile elf{"ebpf-samples/build/twomaps.o", "bad-section-entry-size"};
    patch_section_table_entry_size(elf.path(), 1);

    REQUIRE_THROWS_WITH((ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(".text")),
                        Catch::Matchers::ContainsSubstring("invalid entry size"));
}

TEST_CASE("ELF loader honors big-endian section header metadata", "[elf][hardening]") {

    TempElfFile elf{"ebpf-samples/build/twomaps.o", "bad-big-endian-section-entry-size"};
    patch_elf_data_encoding(elf.path(), ELFIO::ELFDATA2MSB);
    patch_section_table_entry_size(elf.path(), 1);

    REQUIRE_THROWS_WITH((ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(".text")),
                        Catch::Matchers::ContainsSubstring("invalid entry size"));
}

TEST_CASE("ELF loader validates extended section header counts", "[elf][hardening]") {

    TempElfFile elf{"ebpf-samples/build/twomaps.o", "bad-extended-section-count"};
    const auto file_size = std::filesystem::file_size(elf.path());
    patch_section_table_count(elf.path(), 0);
    patch_null_section_size(elf.path(), file_size + 1);

    REQUIRE_THROWS_WITH((ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(".text")),
                        Catch::Matchers::ContainsSubstring("section header table"));
}

// ELFIO copies every section's and segment's file range while loading, so headers that each stay within the
// file but overlap one another must be refused before the load rather than after it.
TEST_CASE("ELF loader rejects sections that together exceed the file size", "[elf][hardening]") {

    TempElfFile elf{"ebpf-samples/build/twomaps.o", "overlapping-sections"};
    patch_section_offset(elf.path(), ".rel.BTF", 0);
    patch_section_size(elf.path(), ".rel.BTF", std::filesystem::file_size(elf.path()));

    REQUIRE_THROWS_WITH((ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(".text")),
                        Catch::Matchers::ContainsSubstring("exceed the file size"));
}

TEST_CASE("ELF loader rejects program headers", "[elf][hardening]") {

    TempElfFile elf{"ebpf-samples/build/twomaps.o", "program-headers"};
    patch_program_header_count(elf.path(), 1);

    REQUIRE_THROWS_WITH((ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(".text")),
                        Catch::Matchers::ContainsSubstring("has program headers"));
}

TEST_CASE("ELF loader rejects relocation sections with out-of-bounds file offsets", "[elf][hardening]") {

    TempElfFile elf{"ebpf-samples/build/twomaps.o", "bad-reloc-offset"};
    const auto file_size = std::filesystem::file_size(elf.path());
    patch_section_offset(elf.path(), ".rel.BTF", file_size + 4096);

    REQUIRE_THROWS_WITH((ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(".text")),
                        Catch::Matchers::ContainsSubstring("out-of-bounds file range"));
}

TEST_CASE("ELF loader rejects relocation sections with invalid entry size", "[elf][hardening]") {

    TempElfFile elf{"ebpf-samples/build/twomaps.o", "bad-reloc-entry-size"};
    patch_section_entry_size(elf.path(), ".rel.text", sizeof(ELFIO::Elf64_Rel) + 1);

    REQUIRE_THROWS_WITH((ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(".text")),
                        Catch::Matchers::ContainsSubstring("Malformed relocation section"));
}

TEST_CASE("ELF loader rejects malformed legacy maps section record size", "[elf][hardening]") {

    TempElfFile elf{"ebpf-samples/bpf_cilium_test/bpf_lb-DLB_L3.o", "bad-maps-size"};
    // Keep the section in-bounds but make each inferred map record too small.
    patch_section_size(elf.path(), "maps", 24);

    REQUIRE_THROWS_WITH((ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs("2/1")),
                        Catch::Matchers::ContainsSubstring("Malformed legacy maps section"));
}

// A private copy of the table in every program makes loading take programs * maps memory.
TEST_CASE("ELF loader shares one map descriptor table between all programs", "[elf][hardening]") {

    ElfObject elf{"ebpf-samples/bpf_cilium_test/bpf_lb-DLB_L3.o", {}, &g_ebpf_platform_linux};
    const auto& programs = elf.get_programs();
    REQUIRE(programs.size() > 1);
    REQUIRE_FALSE(programs.front().info.map_descriptors->empty());
    for (const RawProgram& program : programs) {
        REQUIRE(program.info.map_descriptors.get() == programs.front().info.map_descriptors.get());
    }
}

// Regression test: when an object carries BTF-defined maps (.BTF + .maps), the map
// descriptors must come from the BTF definitions only. The bytes of .maps are the
// storage of the map variables and are chosen by the object; reading them as legacy
// bpf_map_def records (as a fallback when the BTF map definitions can't be decoded)
// would let the object pick the key/value sizes it is verified against.
TEST_CASE("ELF loader does not read .maps bytes as legacy map records when BTF maps are invalid", "[elf][hardening]") {
    // .maps holds one 32-byte map variable "m". As a legacy bpf_map_def record its bytes read
    // as {type = ARRAY, key_size = 4, value_size = 4096, max_entries = 1}.
    constexpr uint32_t map_record_size = 32;
    constexpr uint32_t legacy_value_size = 4096;
    const std::vector<uint32_t> legacy_record = {2 /* BPF_MAP_TYPE_ARRAY */, 4, legacy_value_size, 1, 0, 0, 0, 0};

    // Build an object with a program that references "m" through a map relocation.
    auto build_object = [&](const std::vector<std::byte>& btf_bytes) {
        ELFIO::elfio writer;
        writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
        writer.set_os_abi(ELFIO::ELFOSABI_NONE);
        writer.set_type(ELFIO::ET_REL);
        writer.set_machine(ELFIO::EM_BPF);

        // r1 = map_fd m (lddw pair, relocated); exit.
        ELFIO::section* text_sec = writer.sections.add(".text");
        text_sec->set_type(ELFIO::SHT_PROGBITS);
        text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
        text_sec->set_addr_align(8);
        std::vector<EbpfInst> insts(3);
        insts[0].opcode = INST_OP_LDDW_IMM;
        insts[0].dst = 1;
        insts[1] = {};
        insts[2].opcode = INST_OP_EXIT;
        text_sec->set_data(reinterpret_cast<const char*>(insts.data()), insts.size() * sizeof(EbpfInst));

        ELFIO::section* maps_sec = writer.sections.add(".maps");
        maps_sec->set_type(ELFIO::SHT_PROGBITS);
        maps_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_WRITE);
        maps_sec->set_addr_align(8);
        maps_sec->set_data(reinterpret_cast<const char*>(legacy_record.data()), map_record_size);

        ELFIO::section* btf_sec = writer.sections.add(".BTF");
        btf_sec->set_type(ELFIO::SHT_PROGBITS);
        btf_sec->set_data(reinterpret_cast<const char*>(btf_bytes.data()), btf_bytes.size());

        ELFIO::section* str_sec = writer.sections.add(".strtab");
        str_sec->set_type(ELFIO::SHT_STRTAB);
        ELFIO::string_section_accessor str_writer(str_sec);

        ELFIO::section* sym_sec = writer.sections.add(".symtab");
        sym_sec->set_type(ELFIO::SHT_SYMTAB);
        sym_sec->set_addr_align(8);
        sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
        sym_sec->set_link(str_sec->get_index());
        sym_sec->set_info(1);
        ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);
        sym_writer.add_symbol(str_writer, "prog", 0, insts.size() * sizeof(EbpfInst), ELFIO::STB_GLOBAL,
                              ELFIO::STT_FUNC, 0, text_sec->get_index());
        const auto map_sym = sym_writer.add_symbol(str_writer, "m", 0, map_record_size, ELFIO::STB_GLOBAL,
                                                   ELFIO::STT_OBJECT, 0, maps_sec->get_index());

        ELFIO::section* rel_sec = writer.sections.add(".rel.text");
        rel_sec->set_type(ELFIO::SHT_REL);
        rel_sec->set_addr_align(8);
        rel_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_REL));
        rel_sec->set_link(sym_sec->get_index());
        rel_sec->set_info(text_sec->get_index());
        ELFIO::relocation_section_accessor rel_writer(writer, rel_sec);
        rel_writer.add_entry(0, map_sym, R_BPF_64_64_TYPE);

        std::ostringstream out_stream;
        writer.save(out_stream);
        return out_stream.str();
    };

    // BTF for `struct { int (*type)[BPF_MAP_TYPE_ARRAY]; int (*max_entries)[1]; int *key; int *value; } m`,
    // i.e. an array map with 4-byte keys and 4-byte values. With `with_type_member == false` the
    // struct lacks the mandatory `type` member and is not a decodable map definition.
    auto build_btf = [](const bool with_type_member) {
        libbtf::btf_type_data btf;
        const auto int_id = btf.append(libbtf::btf_kind_int{.name = "int",
                                                            .size_in_bytes = 4,
                                                            .offset_from_start_in_bits = 0,
                                                            .field_width_in_bits = 32,
                                                            .is_signed = true});
        const auto int_ptr_id = btf.append(libbtf::btf_kind_ptr{.type = int_id});
        // __uint(name, val) is declared as `int (*name)[val]`.
        auto uint_member = [&](const uint32_t value) {
            const auto array_id = btf.append(
                libbtf::btf_kind_array{.element_type = int_id, .index_type = int_id, .count_of_elements = value});
            return btf.append(libbtf::btf_kind_ptr{.type = array_id});
        };
        std::vector<libbtf::btf_kind_struct_member> members;
        if (with_type_member) {
            members.push_back(
                {.name = "type", .type = uint_member(2 /* BPF_MAP_TYPE_ARRAY */), .offset_from_start_in_bits = 0});
        }
        members.push_back({.name = "max_entries", .type = uint_member(1), .offset_from_start_in_bits = 64});
        members.push_back({.name = "key", .type = int_ptr_id, .offset_from_start_in_bits = 128});
        members.push_back({.name = "value", .type = int_ptr_id, .offset_from_start_in_bits = 192});
        const auto map_struct_id = btf.append(
            libbtf::btf_kind_struct{.name = std::nullopt, .members = members, .size_in_bytes = map_record_size});
        const auto var_id =
            btf.append(libbtf::btf_kind_var{.name = "m", .type = map_struct_id, .linkage = libbtf::BTF_LINKAGE_GLOBAL});
        btf.append(libbtf::btf_kind_data_section{.name = ".maps",
                                                 .members = {{.type = var_id, .offset = 0, .size = map_record_size}},
                                                 .size = map_record_size});
        return btf.to_bytes();
    };

    const VerifierOptions options{};

    SECTION("decodable BTF map definition: sizes come from BTF, not from the .maps bytes") {
        std::istringstream in_stream(build_object(build_btf(/*with_type_member=*/true)));
        const auto programs = read_elf(in_stream, "memory", ".text", "", options, &g_ebpf_platform_linux);
        REQUIRE(programs.size() == 1);
        const auto& descriptors = *programs[0].info.map_descriptors;
        const auto it = std::ranges::find_if(descriptors, [](const auto& d) { return d.name == "m"; });
        REQUIRE(it != descriptors.end());
        REQUIRE(it->key_size == 4);
        REQUIRE(it->value_size == 4);
        REQUIRE(it->max_entries == 1);
    }

    SECTION("undecodable BTF map definition: the object is rejected at load") {
        std::istringstream in_stream(build_object(build_btf(/*with_type_member=*/false)));
        REQUIRE_THROWS_WITH(read_elf(in_stream, "memory", ".text", "", options, &g_ebpf_platform_linux),
                            Catch::Matchers::ContainsSubstring("Unsupported or invalid BTF map metadata"));
    }
}

TEST_CASE("CO-RE access string offset out-of-bounds fails cleanly", "[elf][core][hardening]") {

    TempElfFile elf{"ebpf-samples/cilium-examples/tcprtt_bpf_bpfel.o", "bad-core-access"};
    patch_first_core_access_string_offset(elf.path(), 0xfffffff0U);

    REQUIRE_THROWS_WITH((ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs("fentry/tcp_close")),
                        Catch::Matchers::ContainsSubstring("Unsupported or invalid CO-RE/BTF relocation data"));
}

// Regression test: a bitfield is loaded through the aligned storage unit that covers all of its bits, so
// FIELD_BYTE_OFFSET, FIELD_BYTE_SIZE and FIELD_LSHIFT_U64 must describe that unit rather than the byte holding the
// first bit and the declared type. Expected values are those of libbpf's bpf_core_calc_field_relo().
TEST_CASE("CO-RE bitfield relocations describe the aligned storage unit", "[elf][core]") {
    auto append_u32 = [](std::string& data, const uint32_t value) {
        for (int shift = 0; shift < 32; shift += 8) {
            data.push_back(static_cast<char>((value >> shift) & 0xFF));
        }
    };
    // FIELD_BYTE_OFFSET, FIELD_BYTE_SIZE, FIELD_LSHIFT_U64, FIELD_RSHIFT_U64.
    constexpr std::array<uint32_t, 4> kinds = {0, 1, 4, 5};
    constexpr uint8_t MOV64_IMM = 0xb7; // r0 = imm

    // `struct s { <int of type_size bytes> f : bit_size; }` with `f` at bit_offset, and a program in section "xdp"
    // with one `r0 = -1` per relocation kind, each relocated against `f`.
    auto load = [&](const uint32_t type_size, const uint32_t bit_offset, const uint32_t bit_size) {
        using namespace std::string_literals;
        const std::string strings = "\0int\0s\0f\0xdp\0"
                                    "0:0\0"s;
        constexpr uint32_t int_name = 1, struct_name = 5, member_name = 7, section_name = 9, access_string = 13;

        std::string types;
        append_u32(types, int_name); // Type 1: BTF_KIND_INT.
        append_u32(types, 1U << 24);
        append_u32(types, type_size);
        append_u32(types, type_size * 8);
        append_u32(types, struct_name); // Type 2: BTF_KIND_STRUCT, kind_flag set, one member.
        append_u32(types, (1U << 31) | (4U << 24) | 1U);
        append_u32(types, 16);
        append_u32(types, member_name);
        append_u32(types, 1);
        append_u32(types, (bit_size << 24) | bit_offset);

        std::string btf;
        append_u32(btf, 0x0001eb9f); // magic, version 1, no flags.
        append_u32(btf, 24);         // hdr_len
        append_u32(btf, 0);          // type_off
        append_u32(btf, gsl::narrow<uint32_t>(types.size()));
        append_u32(btf, gsl::narrow<uint32_t>(types.size())); // str_off
        append_u32(btf, gsl::narrow<uint32_t>(strings.size()));
        btf += types + strings;

        std::string core_relos;
        append_u32(core_relos, 16); // Record size.
        append_u32(core_relos, section_name);
        append_u32(core_relos, gsl::narrow<uint32_t>(kinds.size()));
        std::string insts;
        for (const uint32_t kind : kinds) {
            append_u32(core_relos, gsl::narrow<uint32_t>(insts.size())); // insn_off
            append_u32(core_relos, 2);                                   // type_id
            append_u32(core_relos, access_string);
            append_u32(core_relos, kind);
            append_u32(insts, MOV64_IMM);
            append_u32(insts, 0xffffffff);
        }
        append_u32(insts, INST_OP_EXIT);
        append_u32(insts, 0);

        std::string btf_ext;
        append_u32(btf_ext, 0x0001eb9f); // magic, version 1, no flags.
        append_u32(btf_ext, 32);         // hdr_len
        append_u32(btf_ext, 0);          // func_info_off
        append_u32(btf_ext, 0);          // func_info_len
        append_u32(btf_ext, 0);          // line_info_off
        append_u32(btf_ext, 0);          // line_info_len
        append_u32(btf_ext, 0);          // core_relo_off
        append_u32(btf_ext, gsl::narrow<uint32_t>(core_relos.size()));
        btf_ext += core_relos;

        ELFIO::elfio writer;
        writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
        writer.set_os_abi(ELFIO::ELFOSABI_NONE);
        writer.set_type(ELFIO::ET_REL);
        writer.set_machine(ELFIO::EM_BPF);

        ELFIO::section* prog_sec = writer.sections.add("xdp");
        prog_sec->set_type(ELFIO::SHT_PROGBITS);
        prog_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
        prog_sec->set_addr_align(8);
        prog_sec->set_data(insts);

        ELFIO::section* btf_sec = writer.sections.add(".BTF");
        btf_sec->set_type(ELFIO::SHT_PROGBITS);
        btf_sec->set_addr_align(4);
        btf_sec->set_data(btf);

        ELFIO::section* btf_ext_sec = writer.sections.add(".BTF.ext");
        btf_ext_sec->set_type(ELFIO::SHT_PROGBITS);
        btf_ext_sec->set_addr_align(4);
        btf_ext_sec->set_data(btf_ext);

        ELFIO::section* str_sec = writer.sections.add(".strtab");
        str_sec->set_type(ELFIO::SHT_STRTAB);
        ELFIO::string_section_accessor str_writer(str_sec);

        ELFIO::section* sym_sec = writer.sections.add(".symtab");
        sym_sec->set_type(ELFIO::SHT_SYMTAB);
        sym_sec->set_addr_align(8);
        sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
        sym_sec->set_link(str_sec->get_index());
        sym_sec->set_info(1);
        ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);
        sym_writer.add_symbol(str_writer, "prog", 0, insts.size(), ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                              prog_sec->get_index());

        std::ostringstream out_stream;
        writer.save(out_stream);
        std::istringstream in_stream(out_stream.str());

        const auto programs = read_elf(in_stream, "memory", "xdp", "", VerifierOptions{}, &g_ebpf_platform_linux);
        REQUIRE(programs.size() == 1);
        REQUIRE(programs[0].core_relocation_count == kinds.size());
        std::array<int32_t, kinds.size()> values{};
        for (size_t i = 0; i < kinds.size(); ++i) {
            values[i] = programs[0].prog.at(i).imm;
        }
        return values;
    };

    // Within the first byte of the declared type's unit.
    REQUIRE(load(1, 3, 4) == std::array{0, 1, 57, 60});
    // Starts in a later byte of the unit: the offset is that of the unit.
    REQUIRE(load(4, 16, 16) == std::array{0, 4, 32, 48});
    REQUIRE(load(8, 104, 10) == std::array{8, 8, 14, 54});
    // Straddles the declared type's unit: the unit is doubled until it covers the field.
    REQUIRE(load(1, 117, 5) == std::array{14, 2, 54, 59});
    REQUIRE(load(4, 28, 12) == std::array{0, 8, 24, 52});
    // No aligned 64-bit unit covers the field.
    REQUIRE_THROWS_WITH(load(4, 63, 2), Catch::Matchers::ContainsSubstring("cannot be read with a 64-bit load"));
}

// The first accessor of a CO-RE access string indexes the root type as an array (ptr[N]),
// contributing N * sizeof(root) bytes; it is not a member index.
TEST_CASE("CO-RE field relocation honors a non-zero root accessor", "[elf][core]") {

    constexpr auto sample = "ebpf-samples/cilium-examples/tcprtt_bpf_bpfel.o";
    constexpr auto section = "fentry/tcp_close";

    // Instruction 1 loads via "0:0:2" on a 16-byte struct sock (member offset 12); instruction 22 loads via
    // "0:0" on a 4-byte struct tcp_sock (member offset 0).
    const auto original = ElfObject{sample, {}, &g_ebpf_platform_linux}.get_programs(section);
    REQUIRE(original.size() == 1);
    REQUIRE(original[0].prog.size() > 22);
    REQUIRE(original[0].prog[1].offset == 12);
    REQUIRE(original[0].prog[22].offset == 0);

    SECTION("root index followed by member indices") {
        TempElfFile elf{sample, "core-root-index-member"};
        patch_core_access_string(elf.path(), 1 * sizeof(EbpfInst), "1:0:2");

        const auto progs = ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(section);
        REQUIRE(progs.size() == 1);
        REQUIRE(progs[0].prog[1].offset == 16 + 12);
    }

    SECTION("root index alone") {
        TempElfFile elf{sample, "core-root-index-only"};
        patch_core_access_string(elf.path(), 22 * sizeof(EbpfInst), "3");

        const auto progs = ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(section);
        REQUIRE(progs.size() == 1);
        REQUIRE(progs[0].prog[22].offset == 3 * 4);
    }
}

TEST_CASE("ELF loader rejects relocation entries with invalid symbol index", "[elf][hardening]") {

    TempElfFile elf{"ebpf-samples/build/twomaps.o", "bad-reloc-symbol-index"};
    patch_first_relocation_symbol_index(elf.path(), ".rel.text", 0x00ffffffU);

    REQUIRE_THROWS_WITH((ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(".text")),
                        Catch::Matchers::ContainsSubstring("Invalid relocation symbol index"));
}

TEST_CASE("ELF loader rejects unsupported relocation types", "[elf][hardening]") {

    TempElfFile elf{"ebpf-samples/build/twomaps.o", "bad-reloc-type"};
    patch_first_relocation_type(elf.path(), ".rel.text", 0xffU);

    REQUIRE_THROWS_WITH((ElfObject{elf.path().string(), {}, &g_ebpf_platform_linux}.get_programs(".text")),
                        Catch::Matchers::ContainsSubstring("Unsupported relocation type"));
}

TEST_CASE("ELF loader rewrites .ksyms function calls to call_btf", "[elf]") {

    ElfObject elf{"ebpf-samples/cilium-ebpf/kfunc-kmod-el.elf", {}, &g_ebpf_platform_linux};
    const auto& progs = elf.get_programs("tc", "call_kfunc");
    REQUIRE(progs.size() == 1);

    const auto resolver = g_ebpf_platform_linux.resolve_ksym_btf_id;
    REQUIRE(resolver != nullptr);
    const auto expected = resolver("bpf_testmod_test_mod_kfunc");
    REQUIRE(expected.has_value());

    const auto& instructions = progs[0].prog;
    const auto call_it = std::find_if(instructions.begin(), instructions.end(),
                                      [](const EbpfInst& inst) { return inst.opcode == INST_OP_CALL; });
    REQUIRE(call_it != instructions.end());
    REQUIRE(call_it->src == INST_CALL_BTF_HELPER);
    REQUIRE(call_it->offset == expected->module);
    REQUIRE(call_it->imm == expected->btf_id);
}

TEST_CASE("ELF loader fails unresolved .ksyms function calls before builtin fallback", "[elf]") {

    ebpf_platform_t platform = g_ebpf_platform_linux;
    platform.resolve_ksym_btf_id = resolve_no_ksym_symbols;

    REQUIRE_THROWS_WITH((ElfObject{"ebpf-samples/cilium-ebpf/kfunc-kmod-el.elf", {}, &platform}.get_programs("tc")),
                        Catch::Matchers::ContainsSubstring("Unresolved symbols found."));
}

TEST_CASE("ELF loader ignores non-function .ksyms entries", "[elf]") {

    ebpf_platform_t platform = g_ebpf_platform_linux;
    platform.resolve_ksym_btf_id = resolve_no_ksym_symbols;

    ElfObject elf{"ebpf-samples/cilium-ebpf/ksym-el.elf", {}, &platform};
    const auto& progs = elf.get_programs("socket", "ksym_test");
    REQUIRE(progs.size() == 1);
}

// Regression test: loading a section used to read every executable section of the file again,
// so listing an object with many sections was cubic in their number (and quadratic in memory).
TEST_CASE("ELF loader reads the file once for all sections", "[elf][hardening]") {

    ebpf_platform_t platform = g_ebpf_platform_linux;
    platform.get_program_type = counting_get_program_type;
    get_program_type_calls = 0;

    ElfObject elf{"ebpf-samples/cilium/bpf_lxc.o", {}, &platform};
    const size_t program_count = elf.list_programs().size();
    REQUIRE(program_count > 1);
    REQUIRE(elf.get_programs().size() == program_count);
    REQUIRE(elf.get_programs("2/1").size() == 1);

    // Every section of this object holds one program, and a pass over the file asks for the
    // type of each section once.
    REQUIRE(get_program_type_calls == program_count);
}

// The single pass must still attribute errors to the section they belong to: a section that
// fails to load does not take the other sections of the object with it.
TEST_CASE("ELF loader keeps load errors local to their section", "[elf]") {

    // The programs in "socket" call a function that the object only declares; those in ".text" are complete.
    ElfObject elf{"ebpf-samples/cilium-ebpf/linked1-el.elf", {}, &g_ebpf_platform_linux};
    for (const ElfProgramInfo& program : elf.list_programs()) {
        INFO("section=" << program.section_name << " function=" << program.function_name);
        if (program.section_name == ".text") {
            REQUIRE_FALSE(program.reject_load);
        } else {
            REQUIRE(program.reject_load);
            REQUIRE(program.reject_load_reason == "Unresolved symbols found.");
        }
    }
    REQUIRE_THROWS_WITH(elf.get_programs("socket"), Catch::Matchers::ContainsSubstring("Unresolved symbols found."));
    REQUIRE(elf.get_programs(".text").size() == 4);
    // Without a section, a program of a section that loaded can still be selected by name, but a section that failed
    // is not skipped: it fails a request for all programs, and one for a program it holds.
    REQUIRE(elf.get_programs("", "l1").size() == 1);
    REQUIRE_THROWS_WITH(
        elf.get_programs("", "entry_l2"),
        Catch::Matchers::ContainsSubstring("Section 'socket' failed to load: Unresolved symbols found."));
    REQUIRE_THROWS_WITH(elf.get_programs(), Catch::Matchers::ContainsSubstring("Section 'socket' failed to load"));
}

TEST_CASE("ELF loader gives BTF maps declared with the same type distinct fds", "[elf]") {

    // outer_map_1 and outer_map_2 are two variables of one typedef, so they share a BTF type ID.
    ElfObject elf{"ebpf-samples/build/map_in_map_typedef.o", {}, &g_ebpf_platform_linux};
    const auto& progs = elf.get_programs(".text", "func");
    REQUIRE(progs.size() == 1);

    const auto& descriptors = *progs[0].info.map_descriptors;
    REQUIRE(descriptors.size() == 3);
    for (const EbpfMapDescriptor& descriptor : descriptors) {
        CAPTURE(descriptor.name, descriptor.original_fd);
        REQUIRE(&g_ebpf_platform_linux.get_map_descriptor(descriptor.original_fd, descriptors) == &descriptor);
    }
}

// Regression test: rewrite_extern_constant_load must not crash when the resolved value
// exceeds INT32_MAX and the load instruction is 8-byte width (LDX DW).
// BPF MOV imm only has a 32-bit immediate; values that don't fit must cause a
// graceful bail-out (return false), not a gsl::narrowing_error exception.
TEST_CASE("rewrite_extern_constant_load bails out on values exceeding int32 range", "[elf][hardening]") {
    // Build a 3-instruction sequence: LDDW pair + LDX DW r2, [r1+0].
    // This is the pattern clang emits for: extern uint64_t LINUX_KERNEL_VERSION;
    auto make_instructions = []() {
        std::vector<EbpfInst> insts(3);
        insts[0].opcode = INST_OP_LDDW_IMM;
        insts[0].dst = 1;
        insts[0].src = 0;
        insts[0].offset = 0;
        insts[0].imm = 0;
        insts[1] = {};
        // LDX DW = INST_CLS_LDX | INST_MODE_MEM | INST_SIZE_DW = 0x79
        insts[2].opcode = static_cast<uint8_t>(INST_CLS_LDX | INST_MODE_MEM | INST_SIZE_DW);
        insts[2].dst = 2;
        insts[2].src = 1;
        insts[2].offset = 0;
        insts[2].imm = 0;
        return insts;
    };

    // Verify bail-out returns false, doesn't throw, and leaves instructions unmodified.
    auto check_bailout_preserves_program = [&](const uint64_t value) {
        const auto original = make_instructions();
        auto insts = original;
        bool result = true;
        CHECK_NOTHROW(result = rewrite_extern_constant_load(insts, 0, value, {}));
        CHECK_FALSE(result);
        CHECK(insts == original);
    };

    SECTION("small value fits in int32 — rewrite succeeds") {
        auto insts = make_instructions();
        REQUIRE(rewrite_extern_constant_load(insts, 0, 42, {}));
    }

    SECTION("INT32_MAX fits — rewrite succeeds") {
        auto insts = make_instructions();
        REQUIRE(rewrite_extern_constant_load(insts, 0, 0x7FFFFFFF, {}));
    }

    SECTION("-1 (0xFFFFFFFFFFFFFFFF) fits via sign-extension — rewrite succeeds") {
        auto insts = make_instructions();
        REQUIRE(rewrite_extern_constant_load(insts, 0, 0xFFFFFFFFFFFFFFFFULL, {}));
    }

    SECTION("0x80000000 exceeds int32 — bails out without mutation") { check_bailout_preserves_program(0x80000000ULL); }

    SECTION("0x100000000 exceeds int32 — bails out without mutation") {
        check_bailout_preserves_program(0x100000000ULL);
    }

    SECTION("0xFFFFFFFF exceeds int32 as uint64 — bails out without mutation") {
        check_bailout_preserves_program(0xFFFFFFFFULL);
    }

    SECTION("large 64-bit value — bails out without mutation") {
        check_bailout_preserves_program(0xDEADBEEFCAFEBABEULL);
    }
}

// Regression test: folding the load of a known extern must not drop the LDDW. The LDDW
// overwrites its destination register; turning it into a no-op lets the register keep a
// previous pointer value, and later accesses through it are verified against that pointer.
TEST_CASE("rewrite_extern_constant_load keeps the LDDW write to the address register", "[elf][hardening]") {
    constexpr EbpfInst lddw_lo{.opcode = INST_OP_LDDW_IMM, .dst = 2, .src = 0, .offset = 0, .imm = 0};
    constexpr EbpfInst ldx_w{.opcode = INST_CLS_LDX | INST_MODE_MEM | INST_SIZE_W, .dst = 3, .src = 2};
    constexpr EbpfInst mov32_imm{.opcode = INST_CLS_ALU | INST_ALU_OP_MOV | INST_SRC_IMM, .dst = 3, .imm = 42};
    constexpr EbpfInst exit{.opcode = INST_OP_EXIT};

    SECTION("the LDDW stays, as the load of the extern's address") {
        std::vector<EbpfInst> insts{lddw_lo, {}, ldx_w, exit};
        REQUIRE(rewrite_extern_constant_load(insts, 0, 42, {}));
        CHECK(insts == std::vector<EbpfInst>{lddw_lo, {}, mov32_imm, exit});
    }

    // A path that jumps past the first slot of the LDDW does not read the extern.
    auto check_bailout_on_jump_to_load = [&](const EbpfInst jump) {
        const std::vector<EbpfInst> original{jump, lddw_lo, {}, ldx_w, exit};
        auto insts = original;
        CHECK_FALSE(rewrite_extern_constant_load(insts, 1, 42, collect_jump_targets(insts)));
        CHECK(insts == original);
    };

    SECTION("conditional jump to the load — bails out without mutation") {
        check_bailout_on_jump_to_load({.opcode = INST_CLS_JMP | (0x1 << 4), .dst = 1, .offset = 2});
    }

    SECTION("jump to the second slot of the LDDW — bails out without mutation") {
        check_bailout_on_jump_to_load({.opcode = INST_OP_JA16, .offset = 1});
    }

    SECTION("32-bit-offset jump to the load — bails out without mutation") {
        check_bailout_on_jump_to_load({.opcode = INST_OP_JA32, .imm = 2});
    }

    SECTION("local call to the load — bails out without mutation") {
        check_bailout_on_jump_to_load({.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = 2});
    }

    SECTION("helper id is not a jump offset — rewrite succeeds") {
        std::vector<EbpfInst> insts{{.opcode = INST_OP_CALL, .imm = 2}, lddw_lo, {}, ldx_w, exit};
        REQUIRE(rewrite_extern_constant_load(insts, 1, 42, collect_jump_targets(insts)));
    }

    // Such a jump could reach a folded load in a subprogram appended after (or before) this one.
    SECTION("jump leaving the program is rejected") {
        CHECK_THROWS_AS(collect_jump_targets({{.opcode = INST_OP_JA16, .offset = 1}, exit}), UnmarshalError);
        CHECK_THROWS_AS(collect_jump_targets({{.opcode = INST_OP_JA16, .offset = -2}, exit}), UnmarshalError);
    }
}

// Regression test: read_elf(istream, path) must work when path is not a real file.
// The load_elf function uses file_size(path) for section-bounds validation, which
// fails for non-file paths like "memory". The fix falls back to stream size.
TEST_CASE("read_elf succeeds with istream and non-file path", "[elf]") {

    // Read a valid ELF file into memory.
    const auto bytes = read_file_bytes("ebpf-samples/build/twomaps.o");
    std::string data(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    std::istringstream stream(data);

    // Use a non-file path — this is how ebpf-for-windows loads ELF from memory.
    VerifierOptions options{};
    auto programs = read_elf(stream, "memory", ".text", "", options, &g_ebpf_platform_linux);
    REQUIRE(!programs.empty());
}

// Verify that the ELF loader rejects FUNC symbols at non-instruction-aligned offsets.
// Such a symbol would split the section at a byte offset that is not an instruction boundary,
// so that the extracted byte span would run past the section data buffer.
TEST_CASE("ELF loader rejects non-instruction-aligned FUNC symbol", "[elf][hardening]") {

    // Build a minimal ELF with an executable section and a FUNC symbol at an unaligned offset.
    // We need enough instructions that the unaligned boundary causes the second iteration
    // to enter read_programs' inner loop with a non-aligned offset.
    ELFIO::elfio writer;
    writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
    writer.set_os_abi(ELFIO::ELFOSABI_NONE);
    writer.set_type(ELFIO::ET_REL);
    writer.set_machine(ELFIO::EM_BPF);

    // Create a .text section with 32 BPF "exit" instructions (256 bytes).
    // This ensures the section is big enough that the second iteration starts
    // at the unaligned boundary.
    ELFIO::section* text_sec = writer.sections.add(".text");
    text_sec->set_type(ELFIO::SHT_PROGBITS);
    text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
    text_sec->set_addr_align(8);
    const uint8_t exit_inst[8] = {0x95, 0, 0, 0, 0, 0, 0, 0};
    std::string inst_data;
    for (int i = 0; i < 32; ++i) {
        inst_data.append(reinterpret_cast<const char*>(exit_inst), sizeof(exit_inst));
    }
    text_sec->set_data(inst_data);

    // Create a string table and symbol table.
    ELFIO::section* str_sec = writer.sections.add(".strtab");
    str_sec->set_type(ELFIO::SHT_STRTAB);
    ELFIO::string_section_accessor str_writer(str_sec);

    ELFIO::section* sym_sec = writer.sections.add(".symtab");
    sym_sec->set_type(ELFIO::SHT_SYMTAB);
    sym_sec->set_addr_align(8);
    sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
    sym_sec->set_link(str_sec->get_index());
    sym_sec->set_info(1); // First global symbol index.
    ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);

    // Add two FUNC symbols: one at offset 0 (the default) and one at UNALIGNED offset 7.
    // The non-aligned FUNC symbol is rejected by get_program_extent before
    // it can produce a non-aligned program boundary.
    sym_writer.add_symbol(str_writer, "prog_a", 0 /* aligned */, 7 /* size */, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                          text_sec->get_index());
    sym_writer.add_symbol(str_writer, "prog_b", 7 /* NOT 8-aligned */, 256 - 7, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                          text_sec->get_index());

    // Serialize to an in-memory stream.
    std::ostringstream out_stream;
    writer.save(out_stream);
    std::istringstream in_stream(out_stream.str());

    VerifierOptions options{};
    REQUIRE_THROWS_WITH(read_elf(in_stream, "memory", ".text", "", options, &g_ebpf_platform_linux),
                        Catch::Matchers::ContainsSubstring("Non-instruction-aligned FUNC symbol"));
}

// Regression test: the name and size of each program were found by walking the whole symbol
// table and copying every symbol name on the way. The number of programs, the number of symbols
// and the length of a name (which any number of symbols may share) are all cheap for the file,
// so load time was cubic in its size: this object of under 200 KiB took tens of seconds.
TEST_CASE("ELF loader does not rescan the symbol table for every program", "[elf][hardening]") {
    constexpr size_t function_count = 2048;
    constexpr size_t unrelated_symbol_count = 2730;

    ELFIO::elfio writer;
    writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
    writer.set_os_abi(ELFIO::ELFOSABI_NONE);
    writer.set_type(ELFIO::ET_REL);
    writer.set_machine(ELFIO::EM_BPF);

    // Every function is a single "exit".
    ELFIO::section* text_sec = writer.sections.add(".text");
    text_sec->set_type(ELFIO::SHT_PROGBITS);
    text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
    text_sec->set_addr_align(8);
    const uint8_t exit_inst[8] = {0x95, 0, 0, 0, 0, 0, 0, 0};
    std::string inst_data;
    for (size_t i = 0; i < function_count; ++i) {
        inst_data.append(reinterpret_cast<const char*>(exit_inst), sizeof(exit_inst));
    }
    text_sec->set_data(inst_data);

    ELFIO::section* str_sec = writer.sections.add(".strtab");
    str_sec->set_type(ELFIO::SHT_STRTAB);
    ELFIO::string_section_accessor str_writer(str_sec);

    ELFIO::section* sym_sec = writer.sections.add(".symtab");
    sym_sec->set_type(ELFIO::SHT_SYMTAB);
    sym_sec->set_addr_align(8);
    sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
    sym_sec->set_link(str_sec->get_index());
    sym_sec->set_info(1); // First global symbol index.
    ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);

    const ELFIO::Elf_Word function_name = str_writer.add_string("f");
    for (size_t i = 0; i < function_count; ++i) {
        sym_writer.add_symbol(function_name, i * sizeof(exit_inst), sizeof(exit_inst), ELFIO::STB_GLOBAL,
                              ELFIO::STT_FUNC, 0, text_sec->get_index());
    }
    // Symbols outside the section are scanned too, and they may all share one name of the greatest length.
    const ELFIO::Elf_Word long_name = str_writer.add_string(std::string(4096, 'x'));
    for (size_t i = 0; i < unrelated_symbol_count; ++i) {
        sym_writer.add_symbol(long_name, 0, 0, ELFIO::STB_GLOBAL, ELFIO::STT_NOTYPE, 0, ELFIO::SHN_ABS);
    }
    // Of several function symbols at one offset, the last one names the program.
    sym_writer.add_symbol(str_writer, "alias", 0, sizeof(exit_inst), ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                          text_sec->get_index());

    std::ostringstream out_stream;
    writer.save(out_stream);
    std::istringstream in_stream(out_stream.str());

    VerifierOptions options{};
    const auto programs = read_elf(in_stream, "memory", ".text", "", options, &g_ebpf_platform_linux);
    REQUIRE(programs.size() == function_count);
    for (size_t i = 0; i < function_count; ++i) {
        REQUIRE(programs[i].insn_off == i * sizeof(exit_inst));
        REQUIRE(programs[i].function_name == (i == 0 ? "alias" : "f"));
        REQUIRE(programs[i].prog.size() == 1);
    }
}

// Regression test: subprogram relocations must be matched to their owning program
// by identity, not by function_name. ELF symbol names need not be unique, so two
// programs can share a name; a relocation's source_offset is an instruction index
// into its OWN program and must not be applied to a different same-named program
// (which could index that program's instruction vector out of bounds).
TEST_CASE("ELF loader does not cross-apply relocations between same-named programs", "[elf][hardening]") {
    // Append one 8-byte eBPF instruction (little-endian) to a section's data.
    auto append_inst = [](std::string& data, const uint8_t opcode, const uint8_t dst, const uint8_t src,
                          const int16_t offset, const int32_t imm) {
        const auto regs = static_cast<uint8_t>((src << 4) | (dst & 0x0F));
        const uint8_t bytes[8] = {
            opcode,
            regs,
            static_cast<uint8_t>(offset & 0xFF),
            static_cast<uint8_t>((offset >> 8) & 0xFF),
            static_cast<uint8_t>(imm & 0xFF),
            static_cast<uint8_t>((imm >> 8) & 0xFF),
            static_cast<uint8_t>((imm >> 16) & 0xFF),
            static_cast<uint8_t>((imm >> 24) & 0xFF),
        };
        data.append(reinterpret_cast<const char*>(bytes), sizeof(bytes));
    };
    constexpr uint8_t MOV64_IMM = 0xb7; // r0 = 0

    ELFIO::elfio writer;
    writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
    writer.set_os_abi(ELFIO::ELFOSABI_NONE);
    writer.set_type(ELFIO::ET_REL);
    writer.set_machine(ELFIO::EM_BPF);

    // Section A: a small program named "shared" (2 instructions, no calls).
    ELFIO::section* text_a = writer.sections.add(".text");
    text_a->set_type(ELFIO::SHT_PROGBITS);
    text_a->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
    text_a->set_addr_align(8);
    std::string a_data;
    append_inst(a_data, MOV64_IMM, 0, 0, 0, 0);
    append_inst(a_data, INST_OP_EXIT, 0, 0, 0, 0);
    text_a->set_data(a_data);

    // Section B: a larger program ALSO named "shared" whose instruction at index 5
    // is a local call to subprogram "sub", carrying a real .rel.text2 relocation with
    // source_offset 5. Under the bug this relocation matches section A's "shared" by
    // name and is applied at index 5 of A's 2-instruction vector (inserting "sub" and
    // then writing past the end of the grown vector). The relocation entry is what
    // carries the cross-applied source_offset 5.
    ELFIO::section* text_b = writer.sections.add(".text2");
    text_b->set_type(ELFIO::SHT_PROGBITS);
    text_b->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
    text_b->set_addr_align(8);
    std::string b_data;
    for (int i = 0; i < 5; ++i) {
        append_inst(b_data, MOV64_IMM, 0, 0, 0, 0);
    }
    // index 5: call local, relocated against "sub" at index 6 (imm -1 is a zero addend).
    append_inst(b_data, INST_OP_CALL, 0, INST_CALL_LOCAL, 0, -1);
    // index 6-7: subprogram "sub".
    append_inst(b_data, MOV64_IMM, 0, 0, 0, 0);
    append_inst(b_data, INST_OP_EXIT, 0, 0, 0, 0);
    text_b->set_data(b_data);

    ELFIO::section* str_sec = writer.sections.add(".strtab");
    str_sec->set_type(ELFIO::SHT_STRTAB);
    ELFIO::string_section_accessor str_writer(str_sec);

    ELFIO::section* sym_sec = writer.sections.add(".symtab");
    sym_sec->set_type(ELFIO::SHT_SYMTAB);
    sym_sec->set_addr_align(8);
    sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
    sym_sec->set_link(str_sec->get_index());
    sym_sec->set_info(1);
    ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);

    // Two FUNC symbols share the name "shared" (in different sections).
    sym_writer.add_symbol(str_writer, "shared", 0, 16, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0, text_a->get_index());
    sym_writer.add_symbol(str_writer, "shared", 0, 48, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0, text_b->get_index());
    const auto sub_sym =
        sym_writer.add_symbol(str_writer, "sub", 48, 16, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0, text_b->get_index());

    // Record a real relocation for the local call at index 5 of section B's "shared",
    // targeting "sub". This is the entry that the vulnerable name-based match applies
    // to section A's same-named program.
    ELFIO::section* rel_sec = writer.sections.add(".rel.text2");
    rel_sec->set_type(ELFIO::SHT_REL);
    rel_sec->set_addr_align(8);
    rel_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_REL));
    rel_sec->set_link(sym_sec->get_index());
    rel_sec->set_info(text_b->get_index());
    ELFIO::relocation_section_accessor rel_writer(writer, rel_sec);
    constexpr ELFIO::Elf64_Addr call_index = 5;
    rel_writer.add_entry(call_index * sizeof(EbpfInst), sub_sym, R_BPF_64_32_TYPE);

    std::ostringstream out_stream;
    writer.save(out_stream);
    std::istringstream in_stream(out_stream.str());

    VerifierOptions options{};
    const auto programs = read_elf(in_stream, "memory", ".text", "", options, &g_ebpf_platform_linux);
    REQUIRE(programs.size() == 1);
    REQUIRE(programs[0].function_name == "shared");
    // Section A's program owns no relocations, so it must be exactly its two
    // original instructions — not corrupted or grown by section B's relocation.
    REQUIRE(programs[0].prog.size() == 2);
}

// Regression test: linking local calls must append every function of a program's call
// graph once. Appending each callee together with its own, already appended, callees
// duplicates a shared callee at every call level: with f(i) calling f(i+1) and f(i+2)
// the linked size of f0 is a Fibonacci number, and a few KB of ELF exhaust memory
// while loading.
TEST_CASE("ELF loader appends a shared subprogram once", "[elf][hardening]") {
    // callees[i] lists the functions called by function i, which is laid out as
    // `call ...; r0 = i; exit`. Function 0 is the program under test.
    std::vector<std::vector<size_t>> callees;

    SECTION("callees sharing their own callees") {
        constexpr size_t function_count = 24;
        callees.resize(function_count);
        for (size_t i = 0; i + 2 < function_count; ++i) {
            callees[i] = {i + 1, i + 2};
        }
    }

    SECTION("callee first reached through an earlier call than its other caller") {
        // 0 calls 1 before 2, but 2 calls 1 as well, so 1 has to be placed after 2.
        callees = {{1, 2}, {3, 3}, {1}, {}};
    }

    ELFIO::elfio writer;
    writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
    writer.set_os_abi(ELFIO::ELFOSABI_NONE);
    writer.set_type(ELFIO::ET_REL);
    writer.set_machine(ELFIO::EM_BPF);

    ELFIO::section* text_sec = writer.sections.add(".text");
    text_sec->set_type(ELFIO::SHT_PROGBITS);
    text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
    text_sec->set_addr_align(8);

    ELFIO::section* str_sec = writer.sections.add(".strtab");
    str_sec->set_type(ELFIO::SHT_STRTAB);
    ELFIO::string_section_accessor str_writer(str_sec);

    ELFIO::section* sym_sec = writer.sections.add(".symtab");
    sym_sec->set_type(ELFIO::SHT_SYMTAB);
    sym_sec->set_addr_align(8);
    sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
    sym_sec->set_link(str_sec->get_index());
    sym_sec->set_info(1);
    ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);

    ELFIO::section* rel_sec = writer.sections.add(".rel.text");
    rel_sec->set_type(ELFIO::SHT_REL);
    rel_sec->set_addr_align(8);
    rel_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_REL));
    rel_sec->set_link(sym_sec->get_index());
    rel_sec->set_info(text_sec->get_index());
    ELFIO::relocation_section_accessor rel_writer(writer, rel_sec);

    constexpr uint8_t MOV64_IMM = 0xb7;
    std::vector<ELFIO::Elf_Word> function_symbols;
    size_t text_size = 0;
    for (size_t i = 0; i < callees.size(); ++i) {
        const std::string name = "f" + std::to_string(i);
        const size_t size = (callees[i].size() + 2) * sizeof(EbpfInst);
        function_symbols.push_back(sym_writer.add_symbol(str_writer, name.c_str(), text_size, size, ELFIO::STB_GLOBAL,
                                                         ELFIO::STT_FUNC, 0, text_sec->get_index()));
        text_size += size;
    }
    std::vector<EbpfInst> instructions;
    for (size_t i = 0; i < callees.size(); ++i) {
        for (const size_t callee : callees[i]) {
            rel_writer.add_entry(instructions.size() * sizeof(EbpfInst), function_symbols[callee], R_BPF_64_32_TYPE);
            instructions.push_back(EbpfInst{.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = -1});
        }
        instructions.push_back(EbpfInst{.opcode = MOV64_IMM, .imm = gsl::narrow<int32_t>(i)});
        instructions.push_back(EbpfInst{.opcode = INST_OP_EXIT});
    }
    text_sec->set_data(reinterpret_cast<const char*>(instructions.data()), text_size);

    std::ostringstream out_stream;
    writer.save(out_stream);
    std::istringstream in_stream(out_stream.str());

    VerifierOptions options{};
    const auto programs = read_elf(in_stream, "memory", ".text", "f0", options, &g_ebpf_platform_linux);
    REQUIRE(programs.size() == 1);
    const std::vector<EbpfInst>& prog = programs[0].prog;

    // Every function is reachable from f0, so f0 consists of exactly one copy of each.
    REQUIRE(prog.size() == instructions.size());

    // The function starting at `pc` is identified by the immediate of its `r0 = i`.
    const auto function_at = [&](size_t pc) {
        while (prog.at(pc).opcode == INST_OP_CALL) {
            ++pc;
        }
        return gsl::narrow<size_t>(prog.at(pc).imm);
    };
    REQUIRE(function_at(0) == 0);
    for (size_t pc = 0; pc < prog.size();) {
        for (const size_t callee : callees[function_at(pc)]) {
            // Callers precede their callees, which pass_inline_local_calls() depends on.
            REQUIRE(prog[pc].imm >= 0);
            REQUIRE(function_at(pc + 1 + prog[pc].imm) == callee);
            ++pc;
        }
        pc += 2;
    }
}

// Regression test: eBPF objects use SHT_REL, so the addend A of "S + A" lives in the
// relocated lddw. It must be honored for named data symbols as it is for section
// symbols; dropping it verifies `arr + 0` where the object file says `arr + 8`.
TEST_CASE("ELF loader applies the in-instruction addend of an lddw relocation against a named symbol",
          "[elf][hardening]") {
    auto append_inst = [](std::string& data, const uint8_t opcode, const uint8_t dst, const uint8_t src,
                          const int32_t imm) {
        const EbpfInst inst{.opcode = opcode, .dst = dst, .src = src, .offset = 0, .imm = imm};
        data.append(reinterpret_cast<const char*>(&inst), sizeof(inst));
    };
    constexpr uint8_t MOV64_IMM = 0xb7;

    ELFIO::elfio writer;
    writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
    writer.set_os_abi(ELFIO::ELFOSABI_NONE);
    writer.set_type(ELFIO::ET_REL);
    writer.set_machine(ELFIO::EM_BPF);

    // xdp: r1 = arr+8 ll; r0 = 0; exit
    ELFIO::section* prog_sec = writer.sections.add("xdp");
    prog_sec->set_type(ELFIO::SHT_PROGBITS);
    prog_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
    prog_sec->set_addr_align(8);
    std::string prog_data;
    append_inst(prog_data, INST_OP_LDDW_IMM, 1, 0, 8);
    append_inst(prog_data, 0, 0, 0, 0);
    append_inst(prog_data, MOV64_IMM, 0, 0, 0);
    append_inst(prog_data, INST_OP_EXIT, 0, 0, 0);
    prog_sec->set_data(prog_data);

    ELFIO::section* data_sec = writer.sections.add(".data");
    data_sec->set_type(ELFIO::SHT_PROGBITS);
    data_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_WRITE);
    data_sec->set_addr_align(4);
    data_sec->set_data(std::string(16, '\0'));

    ELFIO::section* str_sec = writer.sections.add(".strtab");
    str_sec->set_type(ELFIO::SHT_STRTAB);
    ELFIO::string_section_accessor str_writer(str_sec);

    ELFIO::section* sym_sec = writer.sections.add(".symtab");
    sym_sec->set_type(ELFIO::SHT_SYMTAB);
    sym_sec->set_addr_align(8);
    sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
    sym_sec->set_link(str_sec->get_index());
    sym_sec->set_info(1);
    ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);

    sym_writer.add_symbol(str_writer, "prog", 0, 32, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0, prog_sec->get_index());
    const auto arr_sym =
        sym_writer.add_symbol(str_writer, "arr", 4, 12, ELFIO::STB_GLOBAL, ELFIO::STT_OBJECT, 0, data_sec->get_index());

    ELFIO::section* rel_sec = writer.sections.add(".relxdp");
    rel_sec->set_type(ELFIO::SHT_REL);
    rel_sec->set_addr_align(8);
    rel_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_REL));
    rel_sec->set_link(sym_sec->get_index());
    rel_sec->set_info(prog_sec->get_index());
    ELFIO::relocation_section_accessor rel_writer(writer, rel_sec);
    rel_writer.add_entry(0 * sizeof(EbpfInst), arr_sym, R_BPF_64_64_TYPE);

    std::ostringstream out_stream;
    writer.save(out_stream);
    std::istringstream in_stream(out_stream.str());

    VerifierOptions options{};
    const auto programs = read_elf(in_stream, "memory", "xdp", "", options, &g_ebpf_platform_linux);
    REQUIRE(programs.size() == 1);
    const auto& prog = programs[0].prog;
    REQUIRE(prog.size() == 4);
    // arr is at .data+4, so arr+8 is offset 12 into the .data map value.
    REQUIRE(prog[0].src == INST_LD_MODE_MAP_VALUE);
    REQUIRE(prog[1].imm == 12);
}

// Regression test: applying a relocation overwrites the immediate in which a SHT_REL entry keeps
// its addend, so an lddw must not be relocated twice. A second entry for it used to take the map fd
// stored by the first one as its addend, and an entry for its second slot used to replace the offset:
// either way the verified offset into the global data was not the one the object designates.
TEST_CASE("ELF loader rejects a second relocation of an lddw", "[elf][hardening]") {
    struct Relocation {
        size_t slot;
        bool against_arr;
    };
    const auto load = [](const std::vector<Relocation>& relocations) {
        auto append_inst = [](std::string& data, const uint8_t opcode, const uint8_t dst, const int32_t imm) {
            const EbpfInst inst{.opcode = opcode, .dst = dst, .src = 0, .offset = 0, .imm = imm};
            data.append(reinterpret_cast<const char*>(&inst), sizeof(inst));
        };
        constexpr uint8_t MOV64_IMM = 0xb7;

        ELFIO::elfio writer;
        writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
        writer.set_os_abi(ELFIO::ELFOSABI_NONE);
        writer.set_type(ELFIO::ET_REL);
        writer.set_machine(ELFIO::EM_BPF);

        // xdp: r1 = arr+8 ll; r0 = 0; exit
        ELFIO::section* prog_sec = writer.sections.add("xdp");
        prog_sec->set_type(ELFIO::SHT_PROGBITS);
        prog_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
        prog_sec->set_addr_align(8);
        std::string prog_data;
        append_inst(prog_data, INST_OP_LDDW_IMM, 1, 8);
        append_inst(prog_data, 0, 0, 0);
        append_inst(prog_data, MOV64_IMM, 0, 0);
        append_inst(prog_data, INST_OP_EXIT, 0, 0);
        prog_sec->set_data(prog_data);

        ELFIO::section* data_sec = writer.sections.add(".data");
        data_sec->set_type(ELFIO::SHT_PROGBITS);
        data_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_WRITE);
        data_sec->set_addr_align(4);
        data_sec->set_data(std::string(16, '\0'));

        ELFIO::section* str_sec = writer.sections.add(".strtab");
        str_sec->set_type(ELFIO::SHT_STRTAB);
        ELFIO::string_section_accessor str_writer(str_sec);

        ELFIO::section* sym_sec = writer.sections.add(".symtab");
        sym_sec->set_type(ELFIO::SHT_SYMTAB);
        sym_sec->set_addr_align(8);
        sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
        sym_sec->set_link(str_sec->get_index());
        sym_sec->set_info(1);
        ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);

        sym_writer.add_symbol(str_writer, "prog", 0, 32, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0, prog_sec->get_index());
        const auto arr_sym = sym_writer.add_symbol(str_writer, "arr", 4, 12, ELFIO::STB_GLOBAL, ELFIO::STT_OBJECT, 0,
                                                   data_sec->get_index());
        const auto config_sym = sym_writer.add_symbol(str_writer, "__config_x", 0, 0, ELFIO::STB_GLOBAL,
                                                      ELFIO::STT_NOTYPE, 0, ELFIO::SHN_UNDEF);

        ELFIO::section* rel_sec = writer.sections.add(".relxdp");
        rel_sec->set_type(ELFIO::SHT_REL);
        rel_sec->set_addr_align(8);
        rel_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_REL));
        rel_sec->set_link(sym_sec->get_index());
        rel_sec->set_info(prog_sec->get_index());
        ELFIO::relocation_section_accessor rel_writer(writer, rel_sec);
        for (const auto& [slot, against_arr] : relocations) {
            rel_writer.add_entry(slot * sizeof(EbpfInst), against_arr ? arr_sym : config_sym, R_BPF_64_64_TYPE);
        }

        std::ostringstream out_stream;
        writer.save(out_stream);
        std::istringstream in_stream(out_stream.str());

        VerifierOptions options{};
        return read_elf(in_stream, "memory", "xdp", "", options, &g_ebpf_platform_linux);
    };
    const auto multiple_relocations = Catch::Matchers::ContainsSubstring("Multiple relocations in section xdp");

    SECTION("one entry per instruction") {
        const auto programs = load({{.slot = 0, .against_arr = true}});
        REQUIRE(programs.size() == 1);
        // arr is at .data+4, so arr+8 is offset 12 into the .data map value.
        REQUIRE(programs[0].prog.at(0).src == INST_LD_MODE_MAP_VALUE);
        REQUIRE(programs[0].prog.at(1).imm == 12);
    }

    SECTION("two entries for the lddw") {
        REQUIRE_THROWS_WITH(load({{.slot = 0, .against_arr = true}, {.slot = 0, .against_arr = true}}),
                            multiple_relocations);
    }

    const auto lddw_continuation = Catch::Matchers::ContainsSubstring("targets LDDW continuation slot");

    SECTION("an entry for the second slot of the lddw") {
        REQUIRE_THROWS_WITH(load({{.slot = 0, .against_arr = true}, {.slot = 1, .against_arr = false}}),
                            lddw_continuation);
        REQUIRE_THROWS_WITH(load({{.slot = 1, .against_arr = false}, {.slot = 0, .against_arr = true}}),
                            lddw_continuation);
        // A standalone __config_* relocation targeting the LDDW continuation slot must be rejected
        // rather than silently zeroing the high 32 bits of the 64-bit immediate.
        REQUIRE_THROWS_WITH(load({{.slot = 1, .against_arr = false}}), lddw_continuation);
    }
}

// Regression test: the callee of a local call is the function at the section offset
// the relocation designates (S + A), not the first function in that section with the
// same name. ELF symbol names need not be unique, so a decoy with the callee's name
// placed before it would otherwise be analyzed in the callee's place.
TEST_CASE("ELF loader links local calls to the relocation target among same-named functions", "[elf][hardening]") {
    auto set_instructions = [](ELFIO::section* section, const std::vector<EbpfInst>& instructions) {
        section->set_type(ELFIO::SHT_PROGBITS);
        section->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
        section->set_addr_align(8);
        section->set_data(reinterpret_cast<const char*>(instructions.data()), instructions.size() * sizeof(EbpfInst));
    };
    constexpr uint8_t MOV64_IMM = 0xb7;
    constexpr EbpfInst exit{.opcode = INST_OP_EXIT};

    ELFIO::elfio writer;
    writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
    writer.set_os_abi(ELFIO::ELFOSABI_NONE);
    writer.set_type(ELFIO::ET_REL);
    writer.set_machine(ELFIO::EM_BPF);

    // Two functions named "helper": a decoy at index 0 and the callee at index 2.
    const std::vector<EbpfInst> text{
        {.opcode = MOV64_IMM, .imm = 0}, exit, {.opcode = MOV64_IMM, .imm = 1}, {.opcode = MOV64_IMM, .imm = 2}, exit,
    };
    ELFIO::section* text_sec = writer.sections.add(".text");
    set_instructions(text_sec, text);

    // The callee is called twice: through the section symbol with the offset in imm
    // (how clang encodes calls to static functions), and through its own symbol.
    const std::vector<EbpfInst> xdp{
        {.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = 1},
        {.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = -1},
        exit,
    };
    ELFIO::section* prog_sec = writer.sections.add("xdp");
    set_instructions(prog_sec, xdp);

    ELFIO::section* str_sec = writer.sections.add(".strtab");
    str_sec->set_type(ELFIO::SHT_STRTAB);
    ELFIO::string_section_accessor str_writer(str_sec);

    ELFIO::section* sym_sec = writer.sections.add(".symtab");
    sym_sec->set_type(ELFIO::SHT_SYMTAB);
    sym_sec->set_addr_align(8);
    sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
    sym_sec->set_link(str_sec->get_index());
    sym_sec->set_info(4); // First global symbol index.
    ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);

    const auto text_index = text_sec->get_index();
    const auto text_sym =
        sym_writer.add_symbol(str_writer, "", 0, 0, ELFIO::STB_LOCAL, ELFIO::STT_SECTION, 0, text_index);
    sym_writer.add_symbol(str_writer, "helper", 0, 16, ELFIO::STB_LOCAL, ELFIO::STT_FUNC, 0, text_index);
    const auto callee_sym =
        sym_writer.add_symbol(str_writer, "helper", 16, 24, ELFIO::STB_LOCAL, ELFIO::STT_FUNC, 0, text_index);
    sym_writer.add_symbol(str_writer, "prog", 0, 24, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0, prog_sec->get_index());

    ELFIO::section* rel_sec = writer.sections.add(".relxdp");
    rel_sec->set_type(ELFIO::SHT_REL);
    rel_sec->set_addr_align(8);
    rel_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_REL));
    rel_sec->set_link(sym_sec->get_index());
    rel_sec->set_info(prog_sec->get_index());
    ELFIO::relocation_section_accessor rel_writer(writer, rel_sec);
    rel_writer.add_entry(0 * sizeof(EbpfInst), text_sym, R_BPF_64_32_TYPE);
    rel_writer.add_entry(1 * sizeof(EbpfInst), callee_sym, R_BPF_64_32_TYPE);

    std::ostringstream out_stream;
    writer.save(out_stream);
    std::istringstream in_stream(out_stream.str());

    VerifierOptions options{};
    const auto programs = read_elf(in_stream, "memory", "xdp", "", options, &g_ebpf_platform_linux);
    REQUIRE(programs.size() == 1);
    // One copy of the three-instruction callee is appended at index 3, and both calls point to it.
    const auto& prog = programs[0].prog;
    REQUIRE(prog.size() == 6);
    REQUIRE(prog[0].imm == 2);
    REQUIRE(prog[1].imm == 1);
    REQUIRE(prog[3] == EbpfInst{.opcode = MOV64_IMM, .imm = 1});
}

// Regression test: an SHT_RELA entry carries the addend A of "S + A" explicitly, so an explicit 0
// is the addend even when the call's imm would encode another offset in an SHT_REL object.
TEST_CASE("ELF loader honors an explicit zero addend of a RELA local-call relocation", "[elf][hardening]") {
    auto set_instructions = [](ELFIO::section* section, const std::vector<EbpfInst>& instructions) {
        section->set_type(ELFIO::SHT_PROGBITS);
        section->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
        section->set_addr_align(8);
        section->set_data(reinterpret_cast<const char*>(instructions.data()), instructions.size() * sizeof(EbpfInst));
    };
    constexpr uint8_t MOV64_IMM = 0xb7;
    constexpr EbpfInst exit{.opcode = INST_OP_EXIT};

    ELFIO::elfio writer;
    writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
    writer.set_os_abi(ELFIO::ELFOSABI_NONE);
    writer.set_type(ELFIO::ET_REL);
    writer.set_machine(ELFIO::EM_BPF);

    // "callee" starts at index 2 of .text; index 3 is inside it.
    const std::vector<EbpfInst> text{
        {.opcode = MOV64_IMM, .imm = 0}, exit, {.opcode = MOV64_IMM, .imm = 1}, {.opcode = MOV64_IMM, .imm = 2}, exit,
    };
    ELFIO::section* text_sec = writer.sections.add(".text");
    set_instructions(text_sec, text);

    // imm 0 would place the target one instruction past the symbol under REL; the RELA addend says 0.
    const std::vector<EbpfInst> xdp{{.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = 0}, exit};
    ELFIO::section* prog_sec = writer.sections.add("xdp");
    set_instructions(prog_sec, xdp);

    ELFIO::section* str_sec = writer.sections.add(".strtab");
    str_sec->set_type(ELFIO::SHT_STRTAB);
    ELFIO::string_section_accessor str_writer(str_sec);

    ELFIO::section* sym_sec = writer.sections.add(".symtab");
    sym_sec->set_type(ELFIO::SHT_SYMTAB);
    sym_sec->set_addr_align(8);
    sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
    sym_sec->set_link(str_sec->get_index());
    sym_sec->set_info(3); // First global symbol index.
    ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);

    const auto text_index = text_sec->get_index();
    sym_writer.add_symbol(str_writer, "first", 0, 16, ELFIO::STB_LOCAL, ELFIO::STT_FUNC, 0, text_index);
    const auto callee_sym =
        sym_writer.add_symbol(str_writer, "callee", 16, 24, ELFIO::STB_LOCAL, ELFIO::STT_FUNC, 0, text_index);
    sym_writer.add_symbol(str_writer, "prog", 0, 16, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0, prog_sec->get_index());

    ELFIO::section* rel_sec = writer.sections.add(".relaxdp");
    rel_sec->set_type(ELFIO::SHT_RELA);
    rel_sec->set_addr_align(8);
    rel_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_RELA));
    rel_sec->set_link(sym_sec->get_index());
    rel_sec->set_info(prog_sec->get_index());
    ELFIO::relocation_section_accessor rel_writer(writer, rel_sec);
    rel_writer.add_entry(0, callee_sym, R_BPF_64_32_TYPE, 0);

    std::ostringstream out_stream;
    writer.save(out_stream);
    std::istringstream in_stream(out_stream.str());

    VerifierOptions options{};
    const auto programs = read_elf(in_stream, "memory", "xdp", "", options, &g_ebpf_platform_linux);
    REQUIRE(programs.size() == 1);
    // The whole three-instruction callee is appended at index 2.
    const auto& prog = programs[0].prog;
    REQUIRE(prog.size() == 5);
    REQUIRE(prog[0].imm == 1);
    REQUIRE(prog[2] == EbpfInst{.opcode = MOV64_IMM, .imm = 1});
}

// Verify that the ELF loader accepts FUNC symbols at instruction-aligned offsets.
// Companion to the rejection test above — ensures the alignment check does not
// reject well-formed ELF files.
TEST_CASE("ELF loader accepts instruction-aligned FUNC symbols", "[elf][hardening]") {

    ELFIO::elfio writer;
    writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
    writer.set_os_abi(ELFIO::ELFOSABI_NONE);
    writer.set_type(ELFIO::ET_REL);
    writer.set_machine(ELFIO::EM_BPF);

    ELFIO::section* text_sec = writer.sections.add(".text");
    text_sec->set_type(ELFIO::SHT_PROGBITS);
    text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
    text_sec->set_addr_align(8);
    const uint8_t exit_inst[8] = {0x95, 0, 0, 0, 0, 0, 0, 0};
    std::string inst_data;
    for (int i = 0; i < 32; ++i) {
        inst_data.append(reinterpret_cast<const char*>(exit_inst), sizeof(exit_inst));
    }
    text_sec->set_data(inst_data);

    ELFIO::section* str_sec = writer.sections.add(".strtab");
    str_sec->set_type(ELFIO::SHT_STRTAB);
    ELFIO::string_section_accessor str_writer(str_sec);

    ELFIO::section* sym_sec = writer.sections.add(".symtab");
    sym_sec->set_type(ELFIO::SHT_SYMTAB);
    sym_sec->set_addr_align(8);
    sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
    sym_sec->set_link(str_sec->get_index());
    sym_sec->set_info(1);
    ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);

    // Both FUNC symbols are at 8-byte-aligned offsets.
    sym_writer.add_symbol(str_writer, "prog_a", 0, 8, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0, text_sec->get_index());
    sym_writer.add_symbol(str_writer, "prog_b", 8, 256 - 8, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                          text_sec->get_index());

    std::ostringstream out_stream;
    writer.save(out_stream);
    std::istringstream in_stream(out_stream.str());

    VerifierOptions options{};
    const auto programs = read_elf(in_stream, "memory", ".text", "", options, &g_ebpf_platform_linux);
    REQUIRE_FALSE(programs.empty());
}

TEST_CASE("CO-RE array indexing recognizes only flexible trailing members", "[elf][core]") {
    libbtf::btf_type_data types;
    const auto u64 = types.append(libbtf::btf_kind_int{.name = "u64",
                                                       .size_in_bytes = 8,
                                                       .offset_from_start_in_bits = 0,
                                                       .field_width_in_bits = 64,
                                                       .is_signed = false,
                                                       .is_char = false,
                                                       .is_bool = false});
    const auto array = types.append(libbtf::btf_kind_array{u64, u64, 0});
    auto member_type = array;
    std::vector<libbtf::btf_kind_struct_member> members{{"prefix", u64, 0}, {"args", array, 64}};
    uint32_t index = 1;
    bool accepted = true;
    bool as_union = false;
    bool as_root_array = false;
    std::string suffix;

    SECTION("zero-sized trailing struct array") {}
    SECTION("zero index of flexible array") { index = 0; }
    SECTION("single-member raw tracepoint context") { members = {{"args", array, 0}}; }
    SECTION("typedef and const modifiers") {
        const auto alias = types.append(libbtf::btf_kind_typedef{"args_t", array});
        member_type = types.append(libbtf::btf_kind_const{alias});
        members.back().type = member_type;
    }
    SECTION("last union member follows libbpf composite rule") {
        as_union = true;
        members.back().offset_from_start_in_bits = 0;
    }
    SECTION("non-final zero-sized array") {
        members.push_back({"after", u64, 64});
        accepted = false;
    }
    SECTION("unnamed zero-sized array") {
        members.back().name.reset();
        accepted = false;
    }
    SECTION("root zero-sized array") {
        as_root_array = true;
        accepted = false;
    }
    SECTION("fixed array in bounds") { types.replace(array, libbtf::btf_kind_array{u64, u64, 2}); }
    SECTION("fixed trailing array out of bounds") {
        types.replace(array, libbtf::btf_kind_array{u64, u64, 1});
        accepted = false;
    }
    SECTION("inner zero-sized array is not a flexible member") {
        const auto inner = types.append(libbtf::btf_kind_array{u64, u64, 0});
        types.replace(array, libbtf::btf_kind_array{inner, u64, 0});
        suffix = ":1";
        accepted = false;
    }
    SECTION("fixed inner array retains its bound") {
        const auto inner = types.append(libbtf::btf_kind_array{u64, u64, 1});
        types.replace(array, libbtf::btf_kind_array{inner, u64, 0});
        suffix = ":1";
        accepted = false;
    }
    const auto root = as_root_array ? array
                      : as_union    ? types.append(libbtf::btf_kind_union{"context", members, 8})
                                    : types.append(libbtf::btf_kind_struct{"context", members, 8});
    const auto member_index = members.size() == 1 ? 0 : 1;
    const std::string access =
        (as_root_array ? "0:" : "0:" + std::to_string(member_index) + ":") + std::to_string(index) + suffix;
    if (accepted) {
        const auto programs = load_core_array_access(types, root, access);
        REQUIRE(programs.size() == 1);
        REQUIRE(programs[0].core_relocation_count == 1);
        const auto member_offset = members[member_index].offset_from_start_in_bits / 8;
        REQUIRE(programs[0].prog[0].offset == member_offset + index * 8);
    } else {
        REQUIRE_THROWS_WITH(load_core_array_access(types, root, access),
                            Catch::Matchers::ContainsSubstring("array index"));
    }
}

TEST_CASE("CO-RE flexible array offsets cannot wrap or overflow instruction offsets", "[elf][core][hardening]") {
    libbtf::btf_type_data types;
    const auto u64 = types.append(libbtf::btf_kind_int{.name = "u64",
                                                       .size_in_bytes = 8,
                                                       .offset_from_start_in_bits = 0,
                                                       .field_width_in_bits = 64,
                                                       .is_signed = false,
                                                       .is_char = false,
                                                       .is_bool = false});
    auto element = u64;
    std::string access = "0:0:4096";
    std::string error = "does not fit instruction offset field";
    SECTION("instruction offset overflow") {}
    SECTION("bit offset overflow") {
        element = types.append(libbtf::btf_kind_struct{"huge", {}, std::numeric_limits<uint32_t>::max()});
        access = "0:0:4294967295";
        error = "array offset overflow";
    }
    SECTION("struct member offset overflow after array index") {
        element = types.append(libbtf::btf_kind_struct{"huge", {{"field", u64, 64}}, 536870913});
        access = "0:0:4294967288:0";
        error = "member offset overflow";
    }
    SECTION("union member offset overflow after array index") {
        // Malformed BTF must not wrap even when a union member has nonzero offset.
        element = types.append(libbtf::btf_kind_union{"huge", {{"field", u64, 64}}, 536870913});
        access = "0:0:4294967288:0";
        error = "member offset overflow";
    }
    const auto array = types.append(libbtf::btf_kind_array{element, u64, 0});
    const auto root = types.append(libbtf::btf_kind_struct{"context", {{"args", array, 0}}, 0});
    REQUIRE_THROWS_WITH(load_core_array_access(types, root, access), Catch::Matchers::ContainsSubstring(error));
}

// Regression test: the implicit map of a global variable section (.data/.rodata/.bss) is a
// single-entry array map at run time, and "lddw map_by_idx" can name it like any other map.
// Describing it as type 0 ("unknown") exempted it from the helpers' map-type restrictions, so
// e.g. bpf_perf_event_output was accepted on the map backing .bss. Each of the three loader
// paths (no map metadata, legacy maps section, BTF) must record it as an array map.
TEST_CASE("ELF loader describes global variable sections as array maps", "[elf][hardening]") {
    constexpr uint32_t ARRAY_MAP_TYPE = 2; // BPF_MAP_TYPE_ARRAY

    // Build a minimal object: one "exit" program in .text, an 8-byte .data section, and
    // optionally a legacy "maps" section holding one array map record.
    const auto make_elf = [](const bool with_legacy_maps_section) {
        ELFIO::elfio writer;
        writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
        writer.set_os_abi(ELFIO::ELFOSABI_NONE);
        writer.set_type(ELFIO::ET_REL);
        writer.set_machine(ELFIO::EM_BPF);

        ELFIO::section* text_sec = writer.sections.add(".text");
        text_sec->set_type(ELFIO::SHT_PROGBITS);
        text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
        text_sec->set_addr_align(8);
        const uint8_t exit_inst[8] = {0x95, 0, 0, 0, 0, 0, 0, 0};
        text_sec->set_data(reinterpret_cast<const char*>(exit_inst), sizeof(exit_inst));

        ELFIO::section* data_sec = writer.sections.add(".data");
        data_sec->set_type(ELFIO::SHT_PROGBITS);
        data_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_WRITE);
        data_sec->set_addr_align(8);
        data_sec->set_data(std::string(8, '\0'));

        ELFIO::section* str_sec = writer.sections.add(".strtab");
        str_sec->set_type(ELFIO::SHT_STRTAB);
        ELFIO::string_section_accessor str_writer(str_sec);

        ELFIO::section* sym_sec = writer.sections.add(".symtab");
        sym_sec->set_type(ELFIO::SHT_SYMTAB);
        sym_sec->set_addr_align(8);
        sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
        sym_sec->set_link(str_sec->get_index());
        sym_sec->set_info(1);
        ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);

        sym_writer.add_symbol(str_writer, "prog", 0, sizeof(exit_inst), ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                              text_sec->get_index());
        sym_writer.add_symbol(str_writer, "var", 0, 8, ELFIO::STB_GLOBAL, ELFIO::STT_OBJECT, 0, data_sec->get_index());

        if (with_legacy_maps_section) {
            // Legacy map record {type, key_size, value_size, max_entries, map_flags, inner_map_idx, numa_node}
            // describing an ARRAY map with the same shape as the implicit .data map.
            const uint32_t record[7] = {ARRAY_MAP_TYPE, sizeof(uint32_t), 8, 1, 0, 0, 0};
            ELFIO::section* maps_sec = writer.sections.add("maps");
            maps_sec->set_type(ELFIO::SHT_PROGBITS);
            maps_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_WRITE);
            maps_sec->set_addr_align(4);
            maps_sec->set_data(reinterpret_cast<const char*>(record), sizeof(record));
            sym_writer.add_symbol(str_writer, "legacy_map", 0, sizeof(record), ELFIO::STB_GLOBAL, ELFIO::STT_OBJECT, 0,
                                  maps_sec->get_index());
        }

        std::ostringstream out_stream;
        writer.save(out_stream);
        return out_stream.str();
    };

    const auto require_array_maps = [&](const std::vector<RawProgram>& programs, const size_t map_count) {
        REQUIRE(programs.size() == 1);
        REQUIRE(programs[0].info.map_descriptors->size() == map_count);
        for (const auto& descriptor : *programs[0].info.map_descriptors) {
            CAPTURE(descriptor.name);
            REQUIRE(descriptor.key_size == sizeof(uint32_t));
            REQUIRE(descriptor.max_entries == 1);
            REQUIRE(descriptor.type == ARRAY_MAP_TYPE);
        }
    };

    VerifierOptions options{};
    SECTION("object without map definitions") {
        std::istringstream in_stream(make_elf(false));
        require_array_maps(read_elf(in_stream, "memory", ".text", "", options, &g_ebpf_platform_linux), 1);
    }
    SECTION("object with a legacy maps section") {
        std::istringstream in_stream(make_elf(true));
        require_array_maps(read_elf(in_stream, "memory", ".text", "", options, &g_ebpf_platform_linux), 2);
    }
    SECTION("object with BTF") {
        // .bss, .data and .rodata, each described once, from the section scan.
        ElfObject elf{"ebpf-samples/build/global_variable.o", options, &g_ebpf_platform_linux};
        require_array_maps(elf.get_programs(".text"), 3);
    }
}

// Regression test: a global variable section (.bss/.data/.rodata) is backed by one map sized from
// the ELF section header. libbtf also reports such sections as maps, sized by what their BTF DATASEC
// claims; publishing that copy would let the by-index forms of LDDW bound accesses to an 8-byte
// section against a size of the file's choosing.
TEST_CASE("ELF loader sizes global variable maps by ELF section, not by BTF DATASEC", "[elf][hardening]") {
    for (const std::string section_name : {".bss", ".data", ".rodata"}) {
        CAPTURE(section_name);

        // BTF for `long v;` placed in the section, with the DATASEC claiming 1 MiB for it.
        libbtf::btf_type_data btf;
        const auto int_id =
            btf.append(libbtf::btf_kind_int{.name = "long", .size_in_bytes = 8, .field_width_in_bits = 64});
        const auto var_id =
            btf.append(libbtf::btf_kind_var{.name = "v", .type = int_id, .linkage = libbtf::BTF_LINKAGE_GLOBAL});
        btf.append(libbtf::btf_kind_data_section{
            .name = section_name, .members = {{.type = var_id, .offset = 0, .size = 1 << 20}}, .size = 1 << 20});
        const auto btf_bytes = btf.to_bytes();

        ELFIO::elfio writer;
        writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
        writer.set_os_abi(ELFIO::ELFOSABI_NONE);
        writer.set_type(ELFIO::ET_REL);
        writer.set_machine(ELFIO::EM_BPF);

        ELFIO::section* text_sec = writer.sections.add(".text");
        text_sec->set_type(ELFIO::SHT_PROGBITS);
        text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
        text_sec->set_addr_align(8);
        const uint8_t insts[16] = {0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0}; // r0 = 0; exit
        text_sec->set_data(reinterpret_cast<const char*>(insts), sizeof(insts));

        // The section itself is 8 bytes.
        ELFIO::section* data_sec = writer.sections.add(section_name);
        data_sec->set_type(ELFIO::SHT_PROGBITS);
        data_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_WRITE);
        data_sec->set_addr_align(8);
        data_sec->set_data(std::string(8, '\0'));

        ELFIO::section* btf_sec = writer.sections.add(".BTF");
        btf_sec->set_type(ELFIO::SHT_PROGBITS);
        btf_sec->set_data(reinterpret_cast<const char*>(btf_bytes.data()), btf_bytes.size());

        ELFIO::section* str_sec = writer.sections.add(".strtab");
        str_sec->set_type(ELFIO::SHT_STRTAB);
        ELFIO::string_section_accessor str_writer(str_sec);

        ELFIO::section* sym_sec = writer.sections.add(".symtab");
        sym_sec->set_type(ELFIO::SHT_SYMTAB);
        sym_sec->set_addr_align(8);
        sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
        sym_sec->set_link(str_sec->get_index());
        sym_sec->set_info(1);
        ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);
        sym_writer.add_symbol(str_writer, "prog", 0, sizeof(insts), ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                              text_sec->get_index());
        sym_writer.add_symbol(str_writer, "v", 0, 8, ELFIO::STB_GLOBAL, ELFIO::STT_OBJECT, 0, data_sec->get_index());

        std::ostringstream out_stream;
        writer.save(out_stream);
        std::istringstream in_stream(out_stream.str());

        VerifierOptions options{};
        const auto programs = read_elf(in_stream, "memory", ".text", "", options, &g_ebpf_platform_linux);
        REQUIRE(programs.size() == 1);
        const auto& descriptors = *programs[0].info.map_descriptors;
        REQUIRE(descriptors.size() == 1);
        REQUIRE(descriptors[0].name == section_name);
        REQUIRE(descriptors[0].value_size == 8);
    }
}

namespace {

// Builds a minimal BPF object whose program "prog" in section "xdp" is one `r1 = 0 ll` per requested symbol,
// each carrying an R_BPF_64_64 relocation against that symbol, followed by `exit`.
class LddwRelocationElf {
  public:
    LddwRelocationElf() {
        writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
        writer.set_os_abi(ELFIO::ELFOSABI_NONE);
        writer.set_type(ELFIO::ET_REL);
        writer.set_machine(ELFIO::EM_BPF);

        text_sec = writer.sections.add("xdp");
        text_sec->set_type(ELFIO::SHT_PROGBITS);
        text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
        text_sec->set_addr_align(8);

        str_sec = writer.sections.add(".strtab");
        str_sec->set_type(ELFIO::SHT_STRTAB);

        sym_sec = writer.sections.add(".symtab");
        sym_sec->set_type(ELFIO::SHT_SYMTAB);
        sym_sec->set_addr_align(8);
        sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
        sym_sec->set_link(str_sec->get_index());
        sym_sec->set_info(1);
    }

    ELFIO::section* add_data_section(const std::string& name, const std::string& data) {
        ELFIO::section* sec = writer.sections.add(name);
        sec->set_type(ELFIO::SHT_PROGBITS);
        sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_WRITE);
        sec->set_addr_align(4);
        sec->set_data(data);
        return sec;
    }

    ELFIO::Elf_Word add_symbol(const std::string& name, const ELFIO::Elf64_Addr value, const ELFIO::Elf_Xword size,
                               const unsigned char bind, const unsigned char type, const ELFIO::section* sec) {
        ELFIO::string_section_accessor str_writer(str_sec);
        ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);
        return sym_writer.add_symbol(str_writer, name.c_str(), value, size, bind, type, 0, sec->get_index());
    }

    ELFIO::Elf_Word add_object(const std::string& name, const ELFIO::Elf64_Addr value, const ELFIO::Elf_Xword size,
                               const ELFIO::section* sec, const unsigned char bind = ELFIO::STB_LOCAL) {
        return add_symbol(name, value, size, bind, ELFIO::STT_OBJECT, sec);
    }

    RawProgram load(const std::vector<ELFIO::Elf_Word>& relocation_symbols) {
        ELFIO::section* rel_sec = writer.sections.add(".relxdp");
        rel_sec->set_type(ELFIO::SHT_REL);
        rel_sec->set_addr_align(8);
        rel_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_REL));
        rel_sec->set_link(sym_sec->get_index());
        rel_sec->set_info(text_sec->get_index());
        ELFIO::relocation_section_accessor rel_writer(writer, rel_sec);

        std::vector<EbpfInst> text;
        for (const auto symbol : relocation_symbols) {
            rel_writer.add_entry(text.size() * sizeof(EbpfInst), symbol, R_BPF_64_64_TYPE);
            text.push_back(EbpfInst{.opcode = INST_OP_LDDW_IMM, .dst = 1});
            text.push_back(EbpfInst{});
        }
        text.push_back(EbpfInst{.opcode = INST_OP_EXIT});
        const size_t text_size = text.size() * sizeof(EbpfInst);
        text_sec->set_data(reinterpret_cast<const char*>(text.data()), text_size);
        add_symbol("prog", 0, text_size, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, text_sec);

        std::ostringstream out_stream;
        writer.save(out_stream);
        std::istringstream in_stream(out_stream.str());
        auto programs = read_elf(in_stream, "memory", "xdp", "", VerifierOptions{}, &g_ebpf_platform_linux);
        REQUIRE(programs.size() == 1);
        REQUIRE(programs[0].prog.size() == 2 * relocation_symbols.size() + 1);
        return programs[0];
    }

  private:
    ELFIO::elfio writer;
    ELFIO::section* text_sec{};
    ELFIO::section* str_sec{};
    ELFIO::section* sym_sec{};
};

// The value size of the map that the n-th lddw of a LddwRelocationElf program was relocated to.
uint32_t relocated_value_size(const RawProgram& program, const size_t n, const uint8_t expected_src) {
    const EbpfInst& inst = program.prog.at(2 * n);
    REQUIRE(inst.src == expected_src);
    for (const auto& descriptor : *program.info.map_descriptors) {
        if (descriptor.original_fd == inst.imm) {
            return descriptor.value_size;
        }
    }
    FAIL("lddw does not refer to a map descriptor");
    return 0;
}

// Two legacy (28-byte BpfLoadMapDef) array map records with 4-byte and 4096-byte values.
std::string small_and_large_legacy_maps() {
    constexpr uint32_t records[2][7] = {{2, 4, 4, 1}, {2, 4, 4096, 1}};
    return {reinterpret_cast<const char*>(records), sizeof(records)};
}

// BTF with a .maps DATASEC defining array maps with 4-byte and 4096-byte values under the given names.
std::string small_and_large_btf_maps(const std::string& small_name, const std::string& large_name) {
    libbtf::btf_type_data btf_data;
    libbtf::build_btf_map_section(
        {
            {.name = small_name, .type_id = 1, .map_type = 2, .key_size = 4, .value_size = 4, .max_entries = 1},
            {.name = large_name, .type_id = 2, .map_type = 2, .key_size = 4, .value_size = 4096, .max_entries = 1},
        },
        btf_data);
    const auto bytes = btf_data.to_bytes();
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

} // namespace

// Regression tests: a map or global variable relocation must be resolved from the identity of the symbol it refers
// to, not from the symbol or section name. ELF names need not be unique, and resolving by name lets a same-named
// decoy with a larger value size stand in for the map that a loader binds by section and offset.
TEST_CASE("ELF loader resolves same-named legacy map symbols by identity", "[elf][hardening]") {
    LddwRelocationElf elf;
    const auto* maps_sec = elf.add_data_section("maps", small_and_large_legacy_maps());
    const auto small_sym = elf.add_object("map", 0, 28, maps_sec, ELFIO::STB_GLOBAL);
    const auto large_sym = elf.add_object("map", 28, 28, maps_sec, ELFIO::STB_GLOBAL);

    const auto program = elf.load({small_sym, large_sym});
    REQUIRE(relocated_value_size(program, 0, INST_LD_MODE_MAP_FD) == 4);
    REQUIRE(relocated_value_size(program, 1, INST_LD_MODE_MAP_FD) == 4096);
}

// The record size of a legacy maps section is the size of the section divided by the number of its map symbols,
// which is how loaders compute it, and the section must leave no other reading: one global object symbol at the
// start of each record. The size decides the layout of the record, so a section that this reader and a loader
// could divide differently would be verified with fields that mean something else at run time.
TEST_CASE("ELF loader takes the record size of a legacy maps section from its symbols", "[elf][hardening]") {
    LddwRelocationElf elf;
    constexpr auto global = ELFIO::STB_GLOBAL;
    constexpr auto object = ELFIO::STT_OBJECT;
    const auto malformed = [&elf](const ELFIO::Elf_Word symbol, const std::string& why) {
        REQUIRE_THROWS_WITH(elf.load({symbol}), Catch::Matchers::ContainsSubstring("Malformed legacy maps section") &&
                                                    Catch::Matchers::ContainsSubstring(why));
    };

    SECTION("symbols that state no size, one of them unnamed") {
        // Old compilers emit NOTYPE symbols of size 0. An unnamed symbol defines a map like any other.
        const auto* maps_sec = elf.add_data_section("maps", small_and_large_legacy_maps());
        elf.add_symbol("", 0, 0, global, ELFIO::STT_NOTYPE, maps_sec);
        const auto large = elf.add_symbol("large", 28, 0, global, ELFIO::STT_NOTYPE, maps_sec);
        const auto program = elf.load({large});
        REQUIRE(program.info.map_descriptors->size() == 2);
        REQUIRE(relocated_value_size(program, 0, INST_LD_MODE_MAP_FD) == 4096);
    }
    SECTION("iproute2 records whose named symbols state another size") {
        // Three 36-byte struct bpf_elf_map records. Read as 24-byte records by the size of the named symbol,
        // `outer` at byte 72 would be record 3 and its word at byte 92, its own id, an inner_map_idx.
        // {type, size_key, size_value, max_elem, flags, id, pinning, inner_id, inner_idx}
        constexpr uint32_t records[3][9] = {
            {2, 4, 4096, 1, 0, 0, 0, 0, 0}, {2, 4, 8, 1, 0, 2, 0, 0, 0}, {12, 4, 4, 1, 0, 0, 0, 2, 0}};
        const auto* maps_sec =
            elf.add_data_section("maps", std::string(reinterpret_cast<const char*>(records), sizeof(records)));
        elf.add_symbol("", 0, 0, global, object, maps_sec);
        elf.add_symbol("", 36, 0, global, object, maps_sec);
        const auto outer = elf.add_symbol("outer", 72, 24, global, object, maps_sec);
        malformed(outer, "map symbols disagree on the record size (outer has 24 bytes, the records have 36)");
    }
    SECTION("a record without a symbol") {
        // Two 28-byte records and one symbol: a loader would read one 56-byte record.
        const auto* maps_sec = elf.add_data_section("maps", small_and_large_legacy_maps());
        const auto small = elf.add_symbol("small", 0, 28, global, object, maps_sec);
        malformed(small, "map symbols disagree on the record size (small has 28 bytes, the records have 56)");
    }
    SECTION("two symbols in one record") {
        const auto* maps_sec = elf.add_data_section("maps", small_and_large_legacy_maps());
        elf.add_symbol("small", 0, 28, global, object, maps_sec);
        const auto alias = elf.add_symbol("alias", 0, 28, global, object, maps_sec);
        malformed(alias, "symbol 'alias' shares its record with another symbol");
    }
    SECTION("a symbol inside a record") {
        const auto* maps_sec = elf.add_data_section("maps", small_and_large_legacy_maps());
        elf.add_symbol("small", 0, 0, global, object, maps_sec);
        const auto inside = elf.add_symbol("inside", 32, 0, global, object, maps_sec);
        malformed(inside, "symbol 'inside' is not at the start of a record of 28 bytes");
    }
    SECTION("a section that the symbols do not divide") {
        const auto* maps_sec = elf.add_data_section("maps", small_and_large_legacy_maps());
        elf.add_symbol("a", 0, 0, global, object, maps_sec);
        elf.add_symbol("b", 16, 0, global, object, maps_sec);
        const auto c = elf.add_symbol("c", 32, 0, global, object, maps_sec);
        malformed(c, "56 bytes do not divide into the records of 3 map symbols");
    }
    SECTION("a symbol that iproute2 does not count") {
        // iproute2 counts the global OBJECT and NOTYPE symbols. Here it would count one and read a 56-byte record.
        const auto* maps_sec = elf.add_data_section("maps", small_and_large_legacy_maps());
        const auto small = elf.add_symbol("small", 0, 28, global, object, maps_sec);
        SECTION("local") {
            elf.add_symbol("large", 28, 28, ELFIO::STB_LOCAL, object, maps_sec);
            malformed(small, "symbol 'large' is not a global object");
        }
        SECTION("weak") {
            elf.add_symbol("large", 28, 28, ELFIO::STB_WEAK, object, maps_sec);
            malformed(small, "symbol 'large' is not a global object");
        }
        SECTION("a function") {
            elf.add_symbol("large", 28, 28, global, ELFIO::STT_FUNC, maps_sec);
            malformed(small, "symbol 'large' is not a global object");
        }
    }
}

TEST_CASE("ELF loader resolves same-named global variable sections by identity", "[elf][hardening]") {
    LddwRelocationElf elf;
    const auto* small_sec = elf.add_data_section(".data", std::string(4, '\0'));
    const auto* large_sec = elf.add_data_section(".data", std::string(4096, '\0'));
    const auto small_sym = elf.add_object("small_var", 0, 4, small_sec);
    const auto large_sym = elf.add_object("large_var", 0, 4, large_sec);

    const auto program = elf.load({small_sym, large_sym});
    REQUIRE(relocated_value_size(program, 0, INST_LD_MODE_MAP_VALUE) == 4);
    REQUIRE(relocated_value_size(program, 1, INST_LD_MODE_MAP_VALUE) == 4096);
}

TEST_CASE("ELF loader does not confuse a legacy map symbol with a same-named section", "[elf][hardening]") {
    LddwRelocationElf elf;
    const auto* maps_sec = elf.add_data_section("maps", small_and_large_legacy_maps());
    const auto* data_sec = elf.add_data_section(".data", std::string(64, '\0'));
    elf.add_object("small", 0, 28, maps_sec, ELFIO::STB_GLOBAL);
    const auto map_sym = elf.add_object(".data", 28, 28, maps_sec, ELFIO::STB_GLOBAL);
    const auto var_sym = elf.add_object("var", 0, 4, data_sec);

    const auto program = elf.load({map_sym, var_sym});
    REQUIRE(relocated_value_size(program, 0, INST_LD_MODE_MAP_FD) == 4096);
    REQUIRE(relocated_value_size(program, 1, INST_LD_MODE_MAP_VALUE) == 64);
}

TEST_CASE("ELF loader resolves unambiguous BTF map symbols", "[elf][hardening]") {
    LddwRelocationElf elf;
    elf.add_data_section(".BTF", small_and_large_btf_maps("small", "large"));
    const auto* maps_sec = elf.add_data_section(".maps", std::string(64, '\0'));
    const auto small_sym = elf.add_object("small", 0, 32, maps_sec, ELFIO::STB_GLOBAL);
    const auto large_sym = elf.add_object("large", 32, 32, maps_sec, ELFIO::STB_GLOBAL);

    const auto program = elf.load({small_sym, large_sym});
    REQUIRE(relocated_value_size(program, 0, INST_LD_MODE_MAP_FD) == 4);
    REQUIRE(relocated_value_size(program, 1, INST_LD_MODE_MAP_FD) == 4096);
}

// .BTF, .BTF.ext and .maps are found by name. Section names need not be unique, and loaders that find a section by
// name differ in which of several they take: a first-match lookup takes the first, libbpf the last. So an object
// that repeats one of these names could be verified against other maps, or with other CO-RE records, than the
// ones it is loaded with, and it is refused.
TEST_CASE("ELF loader rejects an object that repeats a section it finds by name", "[elf][hardening]") {
    using Catch::Matchers::ContainsSubstring;

    SECTION("one section of each name is accepted") {
        LddwRelocationElf elf;
        elf.add_data_section(".BTF", small_and_large_btf_maps("map", "other"));
        const auto* maps_sec = elf.add_data_section(".maps", std::string(64, '\0'));
        const auto map_sym = elf.add_object("map", 0, 32, maps_sec, ELFIO::STB_GLOBAL);
        REQUIRE(relocated_value_size(elf.load({map_sym}), 0, INST_LD_MODE_MAP_FD) == 4);
    }
    // The two .BTF sections give the map "map" a value of 4096 bytes and of 4 bytes.
    SECTION("two .BTF sections, the larger map first") {
        LddwRelocationElf elf;
        elf.add_data_section(".BTF", small_and_large_btf_maps("other", "map"));
        elf.add_data_section(".BTF", small_and_large_btf_maps("map", "other"));
        const auto* maps_sec = elf.add_data_section(".maps", std::string(64, '\0'));
        const auto map_sym = elf.add_object("map", 0, 32, maps_sec, ELFIO::STB_GLOBAL);
        REQUIRE_THROWS_WITH(elf.load({map_sym}), ContainsSubstring("has more than one section named .BTF"));
    }
    SECTION("two .BTF sections, the larger map last") {
        LddwRelocationElf elf;
        elf.add_data_section(".BTF", small_and_large_btf_maps("map", "other"));
        const auto* maps_sec = elf.add_data_section(".maps", std::string(64, '\0'));
        elf.add_data_section(".BTF", small_and_large_btf_maps("other", "map"));
        const auto map_sym = elf.add_object("map", 0, 32, maps_sec, ELFIO::STB_GLOBAL);
        REQUIRE_THROWS_WITH(elf.load({map_sym}), ContainsSubstring("has more than one section named .BTF"));
    }
    SECTION("two .BTF.ext sections") {
        LddwRelocationElf elf;
        elf.add_data_section(".BTF", small_and_large_btf_maps("map", "other"));
        elf.add_data_section(".BTF.ext", std::string(32, '\0'));
        elf.add_data_section(".BTF.ext", std::string(32, '\0'));
        const auto* maps_sec = elf.add_data_section(".maps", std::string(64, '\0'));
        const auto map_sym = elf.add_object("map", 0, 32, maps_sec, ELFIO::STB_GLOBAL);
        REQUIRE_THROWS_WITH(elf.load({map_sym}), ContainsSubstring("has more than one section named .BTF.ext"));
    }
    SECTION("two .maps sections") {
        LddwRelocationElf elf;
        elf.add_data_section(".BTF", small_and_large_btf_maps("map", "other"));
        elf.add_data_section(".maps", std::string(64, '\0'));
        const auto* maps_sec = elf.add_data_section(".maps", std::string(64, '\0'));
        const auto map_sym = elf.add_object("map", 0, 32, maps_sec, ELFIO::STB_GLOBAL);
        REQUIRE_THROWS_WITH(elf.load({map_sym}), ContainsSubstring("has more than one section named .maps"));
    }
    // libbpf does not read BTF from a section of another type, so the BTF in it is not what the object is loaded with.
    SECTION("a .BTF section that is not SHT_PROGBITS") {
        LddwRelocationElf elf;
        elf.add_data_section(".BTF", small_and_large_btf_maps("map", "other"))->set_type(ELFIO::SHT_NOTE);
        const auto* maps_sec = elf.add_data_section(".maps", std::string(64, '\0'));
        const auto map_sym = elf.add_object("map", 0, 32, maps_sec, ELFIO::STB_GLOBAL);
        REQUIRE_THROWS_WITH(elf.load({map_sym}),
                            ContainsSubstring("Section .BTF of ELF file memory is not of type SHT_PROGBITS"));
    }
    SECTION("a .BTF.ext section that is not SHT_PROGBITS") {
        LddwRelocationElf elf;
        elf.add_data_section(".BTF", small_and_large_btf_maps("map", "other"));
        elf.add_data_section(".BTF.ext", std::string(32, '\0'))->set_type(ELFIO::SHT_NOTE);
        const auto* maps_sec = elf.add_data_section(".maps", std::string(64, '\0'));
        const auto map_sym = elf.add_object("map", 0, 32, maps_sec, ELFIO::STB_GLOBAL);
        REQUIRE_THROWS_WITH(elf.load({map_sym}),
                            ContainsSubstring("Section .BTF.ext of ELF file memory is not of type SHT_PROGBITS"));
    }
    // Sections that the loader finds by index may share a name.
    SECTION("two .data sections") {
        LddwRelocationElf elf;
        elf.add_data_section(".data", std::string(4, '\0'));
        const auto* data_sec = elf.add_data_section(".data", std::string(64, '\0'));
        const auto var_sym = elf.add_object("var", 0, 8, data_sec, ELFIO::STB_GLOBAL);
        REQUIRE(relocated_value_size(elf.load({var_sym}), 0, INST_LD_MODE_MAP_VALUE) == 64);
    }
}

TEST_CASE("ELF loader records what the program may do with each map", "[elf][map]") {
    constexpr uint32_t rdonly_prog = 1U << 7; // BPF_F_RDONLY_PROG
    constexpr uint32_t wronly_prog = 1U << 8; // BPF_F_WRONLY_PROG
    LddwRelocationElf elf;
    // The access of the map that the n-th lddw of the program was relocated to.
    const auto relocated_access = [](const RawProgram& program, const size_t n) {
        const EbpfInst& inst = program.prog.at(2 * n);
        for (const auto& descriptor : *program.info.map_descriptors) {
            if (descriptor.original_fd == inst.imm) {
                return descriptor.program_access;
            }
        }
        FAIL("lddw does not refer to a map descriptor");
        return EbpfMapAccess::read_write;
    };

    SECTION("map_flags of legacy map records") {
        // {type, key_size, value_size, max_entries, map_flags, inner_map_idx, numa_node}
        constexpr uint32_t records[3][7] = {{2, 4, 8, 1, 0}, {2, 4, 8, 1, rdonly_prog}, {2, 4, 8, 1, wronly_prog}};
        const auto* maps_sec =
            elf.add_data_section("maps", std::string(reinterpret_cast<const char*>(records), sizeof(records)));
        const auto plain = elf.add_object("plain", 0, 28, maps_sec, ELFIO::STB_GLOBAL);
        const auto read_only = elf.add_object("read_only", 28, 28, maps_sec, ELFIO::STB_GLOBAL);
        const auto write_only = elf.add_object("write_only", 56, 28, maps_sec, ELFIO::STB_GLOBAL);

        const auto program = elf.load({plain, read_only, write_only});
        REQUIRE(relocated_access(program, 0) == EbpfMapAccess::read_write);
        REQUIRE(relocated_access(program, 1) == EbpfMapAccess::read_only);
        REQUIRE(relocated_access(program, 2) == EbpfMapAccess::write_only);
    }
    SECTION("a legacy map record that is both read-only and write-only") {
        constexpr uint32_t record[7] = {2, 4, 8, 1, rdonly_prog | wronly_prog};
        const auto* maps_sec =
            elf.add_data_section("maps", std::string(reinterpret_cast<const char*>(record), sizeof(record)));
        const auto map = elf.add_object("map", 0, 28, maps_sec, ELFIO::STB_GLOBAL);
        REQUIRE_THROWS_WITH(elf.load({map}), Catch::Matchers::ContainsSubstring("both read-only and write-only"));
    }
    SECTION("map_flags of BTF-defined maps") {
        // `struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); int *key; int *value;
        //           __uint(map_flags, flags); }` for each of the maps below, where __uint(name, val) is
        // `int (*name)[val]`.
        const std::vector<std::pair<std::string, uint32_t>> maps{
            {"plain", 0}, {"read_only", rdonly_prog}, {"write_only", wronly_prog}};
        constexpr uint32_t map_record_size = 40;
        libbtf::btf_type_data btf;
        const auto int_id = btf.append(libbtf::btf_kind_int{.name = "int",
                                                            .size_in_bytes = 4,
                                                            .offset_from_start_in_bits = 0,
                                                            .field_width_in_bits = 32,
                                                            .is_signed = true});
        const auto int_ptr_id = btf.append(libbtf::btf_kind_ptr{.type = int_id});
        const auto uint_member = [&](const uint32_t value) {
            const auto array_id = btf.append(
                libbtf::btf_kind_array{.element_type = int_id, .index_type = int_id, .count_of_elements = value});
            return btf.append(libbtf::btf_kind_ptr{.type = array_id});
        };
        libbtf::btf_kind_data_section datasec{.name = ".maps", .members = {}, .size = 0};
        for (const auto& [name, flags] : maps) {
            const std::vector<libbtf::btf_kind_struct_member> members{
                {.name = "type", .type = uint_member(2), .offset_from_start_in_bits = 0},
                {.name = "max_entries", .type = uint_member(1), .offset_from_start_in_bits = 64},
                {.name = "key", .type = int_ptr_id, .offset_from_start_in_bits = 128},
                {.name = "value", .type = int_ptr_id, .offset_from_start_in_bits = 192},
                {.name = "map_flags", .type = uint_member(flags), .offset_from_start_in_bits = 256},
            };
            const auto struct_id = btf.append(
                libbtf::btf_kind_struct{.name = std::nullopt, .members = members, .size_in_bytes = map_record_size});
            const auto var_id = btf.append(
                libbtf::btf_kind_var{.name = name, .type = struct_id, .linkage = libbtf::BTF_LINKAGE_GLOBAL});
            datasec.members.push_back({.type = var_id, .offset = datasec.size, .size = map_record_size});
            datasec.size += map_record_size;
        }
        btf.append(datasec);
        const auto btf_bytes = btf.to_bytes();
        elf.add_data_section(".BTF", std::string(reinterpret_cast<const char*>(btf_bytes.data()), btf_bytes.size()));
        const auto* maps_sec = elf.add_data_section(".maps", std::string(maps.size() * map_record_size, '\0'));
        std::vector<ELFIO::Elf_Word> symbols;
        for (size_t i = 0; i < maps.size(); i++) {
            symbols.push_back(
                elf.add_object(maps[i].first, i * map_record_size, map_record_size, maps_sec, ELFIO::STB_GLOBAL));
        }

        const auto program = elf.load(symbols);
        REQUIRE(relocated_access(program, 0) == EbpfMapAccess::read_write);
        REQUIRE(relocated_access(program, 1) == EbpfMapAccess::read_only);
        REQUIRE(relocated_access(program, 2) == EbpfMapAccess::write_only);
    }
    SECTION("global variable sections") {
        // Loaders create the maps behind .rodata and .rodata.* read-only for the program.
        const auto* data_sec = elf.add_data_section(".data", std::string(8, '\0'));
        const auto* bss_sec = elf.add_data_section(".bss", std::string(8, '\0'));
        const auto* rodata_sec = elf.add_data_section(".rodata", std::string(8, '\0'));
        const auto* rodata_str_sec = elf.add_data_section(".rodata.str1.1", std::string(8, '\0'));

        const auto program =
            elf.load({elf.add_object("d", 0, 8, data_sec), elf.add_object("b", 0, 8, bss_sec),
                      elf.add_object("r", 0, 8, rodata_sec), elf.add_object("s", 0, 8, rodata_str_sec)});
        REQUIRE(relocated_access(program, 0) == EbpfMapAccess::read_write);
        REQUIRE(relocated_access(program, 1) == EbpfMapAccess::read_write);
        REQUIRE(relocated_access(program, 2) == EbpfMapAccess::read_only);
        REQUIRE(relocated_access(program, 3) == EbpfMapAccess::read_only);
    }
}

TEST_CASE("ELF loader rejects relocations against ambiguous BTF map symbols", "[elf][hardening]") {
    LddwRelocationElf elf;
    ELFIO::Elf_Word relocation_symbol{};

    SECTION("symbol name used at two offsets") {
        elf.add_data_section(".BTF", small_and_large_btf_maps("small", "large"));
        const auto* maps_sec = elf.add_data_section(".maps", std::string(64, '\0'));
        relocation_symbol = elf.add_object("large", 0, 32, maps_sec);
        elf.add_object("large", 32, 32, maps_sec, ELFIO::STB_GLOBAL);
    }
    SECTION("two map names at one offset") {
        elf.add_data_section(".BTF", small_and_large_btf_maps("small", "large"));
        const auto* maps_sec = elf.add_data_section(".maps", std::string(64, '\0'));
        elf.add_object("small", 0, 32, maps_sec, ELFIO::STB_GLOBAL);
        relocation_symbol = elf.add_object("large", 0, 32, maps_sec, ELFIO::STB_GLOBAL);
    }
    SECTION("BTF map name defined twice") {
        elf.add_data_section(".BTF", small_and_large_btf_maps("large", "large"));
        const auto* maps_sec = elf.add_data_section(".maps", std::string(64, '\0'));
        relocation_symbol = elf.add_object("large", 0, 32, maps_sec, ELFIO::STB_GLOBAL);
    }

    REQUIRE_THROWS_WITH(elf.load({relocation_symbol}),
                        Catch::Matchers::ContainsSubstring("Map descriptor not found: large"));
}

// Regression test: marking inner-map templates used to scan the whole descriptor table once
// per inner-map reference, and on the legacy maps path every record has one, so an object
// defining n legacy maps cost O(n^2) before analysis started; n is chosen by the file
// (24 bytes and a symbol per record).
TEST_CASE("ELF loader handles large legacy maps sections in linear time", "[elf][hardening]") {
    constexpr uint32_t record_count = 262144;
    constexpr uint32_t bpf_map_type_hash = 1;
    constexpr uint32_t bpf_map_type_hash_of_maps = 13;

    ELFIO::elfio writer;
    writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
    writer.set_os_abi(ELFIO::ELFOSABI_NONE);
    writer.set_type(ELFIO::ET_REL);
    writer.set_machine(ELFIO::EM_BPF);

    // `r0 = 2; exit`: the program does not need to reference any map.
    ELFIO::section* text_sec = writer.sections.add("xdp");
    text_sec->set_type(ELFIO::SHT_PROGBITS);
    text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
    text_sec->set_addr_align(8);
    const uint8_t insts[16] = {0xb7, 0, 0, 0, 2, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0};
    text_sec->set_data(reinterpret_cast<const char*>(insts), sizeof(insts));

    // Legacy `struct bpf_map_def` records: {type, key_size, value_size, max_entries, map_flags, inner_map_idx}.
    // The last record is a map of maps whose inner map is record 1.
    std::string maps_data;
    const auto append_record = [&maps_data](const uint32_t type, const uint32_t value_size,
                                            const uint32_t inner_map_idx) {
        const uint32_t record[6] = {type, sizeof(uint32_t), value_size, 1, 0, inner_map_idx};
        maps_data.append(reinterpret_cast<const char*>(record), sizeof(record));
    };
    for (uint32_t i = 0; i + 1 < record_count; ++i) {
        append_record(bpf_map_type_hash, i % 2 == 0 ? 8 : 8 + i, 0);
    }
    append_record(bpf_map_type_hash_of_maps, sizeof(uint32_t), 1);
    ELFIO::section* maps_sec = writer.sections.add("maps");
    maps_sec->set_type(ELFIO::SHT_PROGBITS);
    maps_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_WRITE);
    maps_sec->set_addr_align(4);
    maps_sec->set_data(maps_data);

    ELFIO::section* str_sec = writer.sections.add(".strtab");
    str_sec->set_type(ELFIO::SHT_STRTAB);
    ELFIO::string_section_accessor str_writer(str_sec);

    ELFIO::section* sym_sec = writer.sections.add(".symtab");
    sym_sec->set_type(ELFIO::SHT_SYMTAB);
    sym_sec->set_addr_align(8);
    sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
    sym_sec->set_link(str_sec->get_index());
    sym_sec->set_info(1);
    ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);
    sym_writer.add_symbol(str_writer, "prog", 0, sizeof(insts), ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                          text_sec->get_index());
    // Each record is a map only with a symbol of its own. The symbols may share a name.
    const ELFIO::Elf_Word map_name = str_writer.add_string("map");
    for (uint32_t i = 0; i < record_count; ++i) {
        sym_writer.add_symbol(map_name, i * 6 * sizeof(uint32_t), 6 * sizeof(uint32_t), ELFIO::STB_GLOBAL,
                              ELFIO::STT_OBJECT, 0, maps_sec->get_index());
    }

    std::ostringstream out_stream;
    writer.save(out_stream);
    std::istringstream in_stream(out_stream.str());

    VerifierOptions options{};
    const auto start = std::chrono::steady_clock::now();
    const auto programs = read_elf(in_stream, "memory", "xdp", "", options, &g_ebpf_platform_linux);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    // Takes tens of seconds with a quadratic loader, well under a second with a linear one.
    REQUIRE(elapsed < std::chrono::seconds(10));

    REQUIRE(programs.size() == 1);
    const auto& descriptors = *programs[0].info.map_descriptors;
    REQUIRE(descriptors.size() == record_count);
    for (size_t i = 0; i < record_count; ++i) {
        // Every definition gets its own mock FD, in order, since all but the last share a map type.
        REQUIRE(descriptors[i].original_fd == gsl::narrow<int>(i + 1));
    }
    REQUIRE(descriptors[1].is_inner_map_template);
    REQUIRE_FALSE(descriptors[3].is_inner_map_template);
}

// Regression test: a CO-RE TYPE_ID_LOCAL relocation must write the relocation's own
// type id (modifiers included, as libbpf does) and, on an LDDW, must replace the whole
// 64-bit immediate. Stripping the typedef made `foo_t` compare equal to `struct foo`,
// and leaving the continuation slot untouched kept the object's hi32 bits, so the
// analysed constant differed from the one a libbpf-compatible loader produces.
TEST_CASE("CO-RE type id relocation keeps modifiers and patches both LDDW slots", "[elf][core]") {
    auto append_u32 = [](std::string& data, const uint32_t value) {
        const uint32_t le = boost::endian::native_to_little(value);
        data.append(reinterpret_cast<const char*>(&le), sizeof(le));
    };
    auto append_inst = [](std::string& data, const uint8_t opcode, const uint8_t dst, const int32_t imm) {
        const uint8_t bytes[8] = {
            opcode,
            dst,
            0,
            0,
            static_cast<uint8_t>(imm & 0xFF),
            static_cast<uint8_t>((imm >> 8) & 0xFF),
            static_cast<uint8_t>((imm >> 16) & 0xFF),
            static_cast<uint8_t>((imm >> 24) & 0xFF),
        };
        data.append(reinterpret_cast<const char*>(bytes), sizeof(bytes));
    };

    ELFIO::elfio writer;
    writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
    writer.set_os_abi(ELFIO::ELFOSABI_NONE);
    writer.set_type(ELFIO::ET_REL);
    writer.set_machine(ELFIO::EM_BPF);

    // r2 = 0x100000000 ll (hi32 set); r3 = 0 ll; exit.
    ELFIO::section* text_sec = writer.sections.add("xdp");
    text_sec->set_type(ELFIO::SHT_PROGBITS);
    text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
    text_sec->set_addr_align(8);
    std::string inst_data;
    append_inst(inst_data, INST_OP_LDDW_IMM, 2, 0);
    append_inst(inst_data, 0, 0, 1);
    append_inst(inst_data, INST_OP_LDDW_IMM, 3, 0);
    append_inst(inst_data, 0, 0, 0);
    append_inst(inst_data, INST_OP_EXIT, 0, 0);
    text_sec->set_data(inst_data);

    ELFIO::section* str_sec = writer.sections.add(".strtab");
    str_sec->set_type(ELFIO::SHT_STRTAB);
    ELFIO::string_section_accessor str_writer(str_sec);

    ELFIO::section* sym_sec = writer.sections.add(".symtab");
    sym_sec->set_type(ELFIO::SHT_SYMTAB);
    sym_sec->set_addr_align(8);
    sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
    sym_sec->set_link(str_sec->get_index());
    sym_sec->set_info(1);
    ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);
    sym_writer.add_symbol(str_writer, "prog", 0, inst_data.size(), ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                          text_sec->get_index());

    // .BTF: id 1 = int, id 2 = struct foo { int a; }, id 3 = typedef foo_t -> struct foo.
    const std::string btf_strings{"\0int\0foo\0a\0foo_t\0xdp\0"
                                  "0\0",
                                  23};
    constexpr uint32_t str_int = 1, str_foo = 5, str_a = 9, str_foo_t = 11, str_xdp = 17, str_0 = 21;
    constexpr uint32_t int_id = 1, struct_id = 2, typedef_id = 3;
    std::string btf_types;
    append_u32(btf_types, str_int);
    append_u32(btf_types, 1U << 24); // BTF_KIND_INT, vlen 0
    append_u32(btf_types, 4);
    append_u32(btf_types, 32); // 32 bits, unsigned
    append_u32(btf_types, str_foo);
    append_u32(btf_types, (4U << 24) | 1); // BTF_KIND_STRUCT, 1 member
    append_u32(btf_types, 4);
    append_u32(btf_types, str_a);
    append_u32(btf_types, int_id);
    append_u32(btf_types, 0);
    append_u32(btf_types, str_foo_t);
    append_u32(btf_types, 8U << 24); // BTF_KIND_TYPEDEF
    append_u32(btf_types, struct_id);

    std::string btf_data{"\x9f\xeb\x01\x00", 4};
    append_u32(btf_data, 24); // hdr_len
    append_u32(btf_data, 0);  // type_off
    append_u32(btf_data, gsl::narrow<uint32_t>(btf_types.size()));
    append_u32(btf_data, gsl::narrow<uint32_t>(btf_types.size())); // str_off
    append_u32(btf_data, gsl::narrow<uint32_t>(btf_strings.size()));
    btf_data += btf_types + btf_strings;

    ELFIO::section* btf_sec = writer.sections.add(".BTF");
    btf_sec->set_type(ELFIO::SHT_PROGBITS);
    btf_sec->set_data(btf_data);

    // .BTF.ext: two TYPE_ID_LOCAL records in section "xdp": the first LDDW names the
    // typedef, the second the struct.
    constexpr uint32_t BPF_CORE_TYPE_ID_LOCAL = 6;
    std::string core_relo;
    append_u32(core_relo, 16); // record size
    append_u32(core_relo, str_xdp);
    append_u32(core_relo, 2); // num_info
    for (const auto [insn_off, type_id] : {std::pair{0U, typedef_id}, std::pair{16U, struct_id}}) {
        append_u32(core_relo, insn_off);
        append_u32(core_relo, type_id);
        append_u32(core_relo, str_0);
        append_u32(core_relo, BPF_CORE_TYPE_ID_LOCAL);
    }

    std::string btf_ext_data{"\x9f\xeb\x01\x00", 4};
    append_u32(btf_ext_data, 32); // hdr_len
    for (int i = 0; i < 4; ++i) {
        append_u32(btf_ext_data, 0); // func_info / line_info off+len
    }
    append_u32(btf_ext_data, 0); // core_relo_off
    append_u32(btf_ext_data, gsl::narrow<uint32_t>(core_relo.size()));
    btf_ext_data += core_relo;

    ELFIO::section* btf_ext_sec = writer.sections.add(".BTF.ext");
    btf_ext_sec->set_type(ELFIO::SHT_PROGBITS);
    btf_ext_sec->set_data(btf_ext_data);

    std::ostringstream out_stream;
    writer.save(out_stream);
    std::istringstream in_stream(out_stream.str());

    VerifierOptions options{};
    const auto programs = read_elf(in_stream, "memory", "xdp", "", options, &g_ebpf_platform_linux);
    REQUIRE(programs.size() == 1);
    const auto& prog = programs[0].prog;
    REQUIRE(prog.size() == 5);
    REQUIRE(programs[0].core_relocation_count == 2);
    // r2 = typedef id, with the shipped hi32 bits cleared; r3 = struct id.
    CHECK(prog[0].imm == typedef_id);
    CHECK(prog[1].imm == 0);
    CHECK(prog[2].imm == struct_id);
    CHECK(prog[3].imm == 0);
}

namespace {
/// An object of executable sections, each with its FUNC symbols, and a .BTF and .BTF.ext with CO-RE relocations.
/// The .BTF holds `int` (type 1) and `struct s` (type 2) or `union s`, with one int member `f`.
struct CoreObject {
    struct Function {
        std::string name;
        size_t start; ///< Index of the function's first instruction in its section.
    };
    struct Section {
        std::string name;
        std::vector<EbpfInst> insts;
        std::vector<Function> functions;
    };
    struct Relocation {
        uint32_t insn_off; ///< Byte offset of the relocated instruction in the section.
        uint32_t kind;     ///< A bpf_core_relo_kind.
    };

    std::vector<Section> sections;
    std::string core_section; ///< The section the CO-RE relocations name.
    std::vector<Relocation> relocations;
    /// Indices of the instructions of the first section with an entry against the undefined LINUX_KERNEL_VERSION.
    std::vector<size_t> extern_relocations;
    bool is_union = false;
    bool kind_flag = false;
    uint32_t member_offset_field = 32; ///< The btf_member offset field of `f`.
    uint32_t aggregate_size = 8;

    [[nodiscard]]
    std::string build() const {
        const auto append_u32 = [](std::string& data, const uint32_t value) {
            const uint32_t le = boost::endian::native_to_little(value);
            data.append(reinterpret_cast<const char*>(&le), sizeof(le));
        };

        const std::string strings = std::string{"\0int\0s\0f\0", 9} + core_section + '\0' + "0:0" + '\0';
        constexpr uint32_t int_name = 1, aggregate_name = 5, member_name = 7, section_name = 9;
        const auto access_string = gsl::narrow<uint32_t>(section_name + core_section.size() + 1);
        std::string types;
        append_u32(types, int_name); // Type 1: 32-bit int.
        append_u32(types, 1U << 24);
        append_u32(types, 4);
        append_u32(types, 32);
        append_u32(types, aggregate_name); // Type 2: struct or union with one member.
        append_u32(types, (kind_flag ? 1U << 31 : 0U) | ((is_union ? 5U : 4U) << 24) | 1U);
        append_u32(types, aggregate_size);
        append_u32(types, member_name);
        append_u32(types, 1);
        append_u32(types, member_offset_field);

        std::string btf;
        append_u32(btf, 0x0001eb9f); // magic, version 1, no flags.
        append_u32(btf, 24);         // hdr_len
        append_u32(btf, 0);          // type_off
        append_u32(btf, gsl::narrow<uint32_t>(types.size()));
        append_u32(btf, gsl::narrow<uint32_t>(types.size())); // str_off
        append_u32(btf, gsl::narrow<uint32_t>(strings.size()));
        btf += types + strings;

        std::string core_relos;
        append_u32(core_relos, 16); // Record size.
        append_u32(core_relos, section_name);
        append_u32(core_relos, gsl::narrow<uint32_t>(relocations.size()));
        for (const auto& [insn_off, kind] : relocations) {
            append_u32(core_relos, insn_off);
            append_u32(core_relos, 2); // type_id
            append_u32(core_relos, access_string);
            append_u32(core_relos, kind);
        }
        std::string btf_ext;
        append_u32(btf_ext, 0x0001eb9f); // magic, version 1, no flags.
        append_u32(btf_ext, 32);         // hdr_len
        for (int i = 0; i < 4; ++i) {
            append_u32(btf_ext, 0); // func_info and line_info offset and length.
        }
        append_u32(btf_ext, 0); // core_relo_off
        append_u32(btf_ext, gsl::narrow<uint32_t>(core_relos.size()));
        btf_ext += core_relos;

        ELFIO::elfio writer;
        writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
        writer.set_os_abi(ELFIO::ELFOSABI_NONE);
        writer.set_type(ELFIO::ET_REL);
        writer.set_machine(ELFIO::EM_BPF);
        std::vector<ELFIO::section*> code_sections;
        for (const auto& section : sections) {
            ELFIO::section* sec = writer.sections.add(section.name);
            sec->set_type(ELFIO::SHT_PROGBITS);
            sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
            sec->set_addr_align(8);
            sec->set_data(reinterpret_cast<const char*>(section.insts.data()), section.insts.size() * sizeof(EbpfInst));
            code_sections.push_back(sec);
        }
        for (const auto& [name, data] : {std::pair{".BTF", &btf}, std::pair{".BTF.ext", &btf_ext}}) {
            ELFIO::section* sec = writer.sections.add(name);
            sec->set_type(ELFIO::SHT_PROGBITS);
            sec->set_addr_align(4);
            sec->set_data(*data);
        }

        ELFIO::section* str_sec = writer.sections.add(".strtab");
        str_sec->set_type(ELFIO::SHT_STRTAB);
        ELFIO::string_section_accessor str_writer(str_sec);
        ELFIO::section* sym_sec = writer.sections.add(".symtab");
        sym_sec->set_type(ELFIO::SHT_SYMTAB);
        sym_sec->set_addr_align(8);
        sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
        sym_sec->set_link(str_sec->get_index());
        sym_sec->set_info(1); // First global symbol.
        ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);
        for (size_t i = 0; i < sections.size(); ++i) {
            const auto& functions = sections[i].functions;
            for (size_t f = 0; f < functions.size(); ++f) {
                const size_t end = f + 1 < functions.size() ? functions[f + 1].start : sections[i].insts.size();
                sym_writer.add_symbol(str_writer, functions[f].name.c_str(), functions[f].start * sizeof(EbpfInst),
                                      (end - functions[f].start) * sizeof(EbpfInst), ELFIO::STB_GLOBAL, ELFIO::STT_FUNC,
                                      0, code_sections[i]->get_index());
            }
        }
        if (!extern_relocations.empty()) {
            const ELFIO::Elf_Word extern_symbol = sym_writer.add_symbol(
                str_writer, "LINUX_KERNEL_VERSION", 0, 0, ELFIO::STB_GLOBAL, ELFIO::STT_NOTYPE, 0, ELFIO::SHN_UNDEF);
            ELFIO::section* rel_sec = writer.sections.add(".rel" + sections.at(0).name);
            rel_sec->set_type(ELFIO::SHT_REL);
            rel_sec->set_addr_align(8);
            rel_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_REL));
            rel_sec->set_link(sym_sec->get_index());
            rel_sec->set_info(code_sections.at(0)->get_index());
            ELFIO::relocation_section_accessor rel_writer(writer, rel_sec);
            for (const size_t instruction : extern_relocations) {
                rel_writer.add_entry(instruction * sizeof(EbpfInst), extern_symbol, R_BPF_64_64_TYPE);
            }
        }

        std::ostringstream out_stream;
        writer.save(out_stream);
        return out_stream.str();
    }
};

constexpr uint32_t CORE_FIELD_BYTE_OFFSET = 0;
constexpr uint8_t CORE_TEST_MOV64_IMM = INST_CLS_ALU64 | INST_ALU_OP_MOV | INST_SRC_IMM;

std::vector<RawProgram> read_core_object(const CoreObject& object, const std::string& section,
                                         const std::string& function = "") {
    std::istringstream in_stream(object.build());
    return read_elf(in_stream, "memory", section, function, VerifierOptions{}, &g_ebpf_platform_linux);
}
} // namespace

// A static map is referenced through the unnamed section symbol of its map section. The loader cannot resolve that to a
// map, and must not leave the LDDW's placeholder immediate to be analyzed as a constant. The same object referencing
// the map through its named symbol loads.
TEST_CASE("ELF loader rejects a map reference through a section symbol", "[elf][hardening]") {
    constexpr uint8_t MOV64_IMM = INST_CLS_ALU64 | INST_ALU_OP_MOV | INST_SRC_IMM;
    // One legacy map record: hash map, key_size 4, value_size 8, max_entries 16.
    constexpr uint32_t map_record[5] = {1, 4, 8, 16, 0};

    const auto build_object = [&](const bool reference_map_by_name) {
        ELFIO::elfio writer;
        writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
        writer.set_os_abi(ELFIO::ELFOSABI_NONE);
        writer.set_type(ELFIO::ET_REL);
        writer.set_machine(ELFIO::EM_BPF);

        const auto add_section = [&](const std::string& name, const ELFIO::Elf_Xword flags, const void* data,
                                     const size_t size) {
            ELFIO::section* sec = writer.sections.add(name);
            sec->set_type(ELFIO::SHT_PROGBITS);
            sec->set_flags(flags);
            sec->set_addr_align(8);
            sec->set_data(static_cast<const char*>(data), size);
            return sec;
        };
        ELFIO::section* maps_sec =
            add_section("maps", ELFIO::SHF_ALLOC | ELFIO::SHF_WRITE, map_record, sizeof(map_record));
        // prog: r1 = <maps + 0> ll; r0 = 0; exit
        const std::vector<EbpfInst> prog_insts{EbpfInst{.opcode = INST_OP_LDDW_IMM, .dst = 1}, EbpfInst{},
                                               EbpfInst{.opcode = MOV64_IMM}, EbpfInst{.opcode = INST_OP_EXIT}};
        ELFIO::section* socket_sec = add_section("socket", ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR, prog_insts.data(),
                                                 prog_insts.size() * sizeof(EbpfInst));

        ELFIO::section* str_sec = writer.sections.add(".strtab");
        str_sec->set_type(ELFIO::SHT_STRTAB);
        ELFIO::string_section_accessor str_writer(str_sec);

        ELFIO::section* sym_sec = writer.sections.add(".symtab");
        sym_sec->set_type(ELFIO::SHT_SYMTAB);
        sym_sec->set_addr_align(8);
        sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
        sym_sec->set_link(str_sec->get_index());
        sym_sec->set_info(2); // First global symbol.
        ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);

        const auto maps_section_sym =
            sym_writer.add_symbol(str_writer, "", 0, 0, ELFIO::STB_LOCAL, ELFIO::STT_SECTION, 0, maps_sec->get_index());
        const auto map_sym = sym_writer.add_symbol(str_writer, "m", 0, sizeof(map_record), ELFIO::STB_GLOBAL,
                                                   ELFIO::STT_OBJECT, 0, maps_sec->get_index());
        sym_writer.add_symbol(str_writer, "prog", 0, socket_sec->get_size(), ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                              socket_sec->get_index());

        ELFIO::section* rel_sec = writer.sections.add(".relsocket");
        rel_sec->set_type(ELFIO::SHT_REL);
        rel_sec->set_addr_align(8);
        rel_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_REL));
        rel_sec->set_link(sym_sec->get_index());
        rel_sec->set_info(socket_sec->get_index());
        ELFIO::relocation_section_accessor(writer, rel_sec)
            .add_entry(0, reference_map_by_name ? map_sym : maps_section_sym, R_BPF_64_64_TYPE);

        std::ostringstream out_stream;
        writer.save(out_stream);
        return out_stream.str();
    };

    VerifierOptions options{};
    {
        std::istringstream in_stream(build_object(true));
        const auto programs = read_elf(in_stream, "memory", "socket", "", options, &g_ebpf_platform_linux);
        REQUIRE(programs.size() == 1);
        REQUIRE(programs[0].prog[0].src == INST_LD_MODE_MAP_FD);
    }
    std::istringstream in_stream(build_object(false));
    REQUIRE_THROWS_WITH(read_elf(in_stream, "memory", "socket", "", options, &g_ebpf_platform_linux),
                        Catch::Matchers::ContainsSubstring("Unresolved symbols found"));
}

// The offset field of a btf_member packs a bitfield size into its top 8 bits only when the struct or union has
// kind_flag set; otherwise all 32 bits are the member's bit offset, and a member 2 MiB or more into its aggregate
// must not have its offset wrapped or be taken for a bitfield.
TEST_CASE("CO-RE field relocations decode member offsets by the BTF kind_flag", "[elf][core]") {
    constexpr uint32_t CORE_FIELD_BYTE_SIZE = 1;
    constexpr uint32_t CORE_FIELD_LSHIFT_U64 = 4;
    constexpr uint32_t CORE_FIELD_RSHIFT_U64 = 5;
    const std::vector<EbpfInst> code(5, EbpfInst{.opcode = CORE_TEST_MOV64_IMM, .imm = -1});
    CoreObject object{
        .sections = {{"xdp", code, {{"prog", 0}}}},
        .core_section = "xdp",
        .relocations = {{0, CORE_FIELD_BYTE_OFFSET},
                        {8, CORE_FIELD_BYTE_SIZE},
                        {16, CORE_FIELD_LSHIFT_U64},
                        {24, CORE_FIELD_RSHIFT_U64}},
    };
    object.sections[0].insts.back() = EbpfInst{.opcode = INST_OP_EXIT};
    const auto relocated_values = [&] {
        const auto programs = read_core_object(object, "xdp");
        REQUIRE(programs.size() == 1);
        REQUIRE(programs[0].core_relocation_count == object.relocations.size());
        return std::array{programs[0].prog[0].imm, programs[0].prog[1].imm, programs[0].prog[2].imm,
                          programs[0].prog[3].imm};
    };

    object.is_union = GENERATE(false, true);
    object.aggregate_size = (1U << 21) + 16;

    SECTION("kind_flag clear: the whole field is the bit offset") {
        object.member_offset_field = (1U << 24) + 64; // Byte 2 MiB + 8, which has bits above the low 24 set.
        REQUIRE(relocated_values() == std::array{(1 << 21) + 8, 4, 32, 32});
    }
    SECTION("kind_flag set: bitfield size and 24-bit bit offset") {
        object.kind_flag = true;
        object.member_offset_field = (12U << 24) | 68; // 12-bit bitfield at bit 68: in the int at byte 8.
        REQUIRE(relocated_values() == std::array{8, 4, 48, 52});
    }
}

namespace {
/// Builds a relocatable BPF object from executable sections, FUNC or undefined symbols, and relocations.
struct TestObjectBuilder {
    struct Section {
        std::string name;
        std::vector<EbpfInst> insts{};
        std::string data{}; ///< The bytes of a section that holds no code, instead of insts.
    };
    struct Symbol {
        std::string name;
        std::optional<size_t> section; ///< Index into sections; undefined when empty.
        ELFIO::Elf64_Addr value{};
        std::optional<ELFIO::Elf_Xword> size{}; ///< st_size; to the end of the section when empty.
        bool weak{};
    };
    struct Relocation {
        size_t section;     ///< Index into sections of the relocated section.
        size_t instruction; ///< Instruction index within that section.
        size_t symbol;      ///< Index into symbols.
        unsigned type;
    };

    std::vector<Section> sections;
    std::vector<Symbol> symbols;
    std::vector<Relocation> relocations;

    [[nodiscard]]
    std::string build() const {
        ELFIO::elfio writer;
        writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
        writer.set_os_abi(ELFIO::ELFOSABI_NONE);
        writer.set_type(ELFIO::ET_REL);
        writer.set_machine(ELFIO::EM_BPF);

        std::vector<ELFIO::section*> elf_sections;
        for (const Section& section : sections) {
            ELFIO::section* sec = writer.sections.add(section.name);
            sec->set_type(ELFIO::SHT_PROGBITS);
            sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
            sec->set_addr_align(8);
            if (section.data.empty()) {
                sec->set_data(reinterpret_cast<const char*>(section.insts.data()),
                              section.insts.size() * sizeof(EbpfInst));
            } else {
                sec->set_flags(ELFIO::SHF_ALLOC);
                sec->set_data(section.data);
            }
            elf_sections.push_back(sec);
        }

        ELFIO::section* str_sec = writer.sections.add(".strtab");
        str_sec->set_type(ELFIO::SHT_STRTAB);
        ELFIO::string_section_accessor str_writer(str_sec);
        ELFIO::section* sym_sec = writer.sections.add(".symtab");
        sym_sec->set_type(ELFIO::SHT_SYMTAB);
        sym_sec->set_addr_align(8);
        sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
        sym_sec->set_link(str_sec->get_index());
        sym_sec->set_info(1); // First global symbol.
        ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);
        std::vector<ELFIO::Elf_Word> symbol_indices;
        for (const Symbol& symbol : symbols) {
            const unsigned char bind = symbol.weak ? ELFIO::STB_WEAK : ELFIO::STB_GLOBAL;
            if (symbol.section) {
                const ELFIO::section* sec = elf_sections.at(*symbol.section);
                const unsigned char type = sections[*symbol.section].data.empty() ? ELFIO::STT_FUNC : ELFIO::STT_OBJECT;
                symbol_indices.push_back(sym_writer.add_symbol(str_writer, symbol.name.c_str(), symbol.value,
                                                               symbol.size.value_or(sec->get_size() - symbol.value),
                                                               bind, type, 0, sec->get_index()));
            } else {
                symbol_indices.push_back(sym_writer.add_symbol(str_writer, symbol.name.c_str(), 0, 0, bind,
                                                               ELFIO::STT_NOTYPE, 0, ELFIO::SHN_UNDEF));
            }
        }

        std::map<size_t, ELFIO::section*> rel_sections;
        for (const Relocation& relocation : relocations) {
            ELFIO::section*& rel_sec = rel_sections[relocation.section];
            if (!rel_sec) {
                const ELFIO::section* target = elf_sections.at(relocation.section);
                rel_sec = writer.sections.add(".rel" + target->get_name());
                rel_sec->set_type(ELFIO::SHT_REL);
                rel_sec->set_addr_align(8);
                rel_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_REL));
                rel_sec->set_link(sym_sec->get_index());
                rel_sec->set_info(target->get_index());
            }
            ELFIO::relocation_section_accessor(writer, rel_sec)
                .add_entry(relocation.instruction * sizeof(EbpfInst), symbol_indices.at(relocation.symbol),
                           relocation.type);
        }

        std::ostringstream out_stream;
        writer.save(out_stream);
        return out_stream.str();
    }
};

constexpr EbpfInst test_mov_r0_0{.opcode = INST_CLS_ALU64 | INST_ALU_OP_MOV | INST_SRC_IMM};
constexpr EbpfInst test_exit{.opcode = INST_OP_EXIT};

std::vector<RawProgram> read_test_object(const std::string& object, const std::string& section) {
    std::istringstream in_stream(object);
    return read_elf(in_stream, "memory", section, "", VerifierOptions{}, &g_ebpf_platform_linux);
}
} // namespace

// The value of a symbol is known only if the loader knows the section that defines it. No name is an exception:
// `__config_*` used to be loaded as 0, so for a function of that name, whose address is never 0, the branch that runs
// was taken to be unreachable, and the store out of bounds in it was not checked.
TEST_CASE("ELF loader does not load a symbol as 0 because of its name", "[elf][hardening]") {
    constexpr uint8_t JEQ64_IMM = INST_CLS_JMP | 0x10;
    constexpr uint8_t STDW = INST_CLS_ST | INST_MODE_MEM | INST_SIZE_DW;
    TestObjectBuilder builder{
        .sections = {{.name = "xdp",
                      // r1 = symbol ll; if r1 == 0 goto +1; *(u64 *)(r10 + 512) = 0; r0 = 0; exit
                      .insts = {EbpfInst{.opcode = INST_OP_LDDW_IMM, .dst = 1}, EbpfInst{},
                                EbpfInst{.opcode = JEQ64_IMM, .dst = 1, .offset = 1},
                                EbpfInst{.opcode = STDW, .dst = 10, .offset = 512}, test_mov_r0_0, test_exit}},
                     {.name = ".text", .insts = {test_mov_r0_0, test_exit}}},
        .symbols = {{.name = "prog", .section = 0}, {.name = "f", .section = 1}},
        .relocations = {{.section = 0, .instruction = 0, .symbol = 1, .type = R_BPF_64_64_TYPE}},
    };
    builder.symbols[1].name = GENERATE("f", "__config_f");
    REQUIRE_THROWS_WITH(read_test_object(builder.build(), "xdp"),
                        Catch::Matchers::ContainsSubstring("Unresolved symbols"));
}

// The second slot of an lddw holds the upper half of its number. Its opcode is 0, which is also the class of the load
// instructions, so a relocation of that slot alone used to be applied: it replaced 0x100000000 by 0.
TEST_CASE("ELF loader rejects a relocation of only the second slot of an lddw", "[elf][hardening]") {
    const auto type = GENERATE(R_BPF_64_64_TYPE, R_BPF_64_32_TYPE);
    const std::string symbol = GENERATE("x", "__config_x");
    const TestObjectBuilder builder{
        .sections = {{.name = "xdp",
                      .insts = {EbpfInst{.opcode = INST_OP_LDDW_IMM, .dst = 1}, EbpfInst{.imm = 1}, test_mov_r0_0,
                                test_exit}}},
        .symbols = {{.name = "prog", .section = 0}, {.name = symbol}},
        .relocations = {{.section = 0, .instruction = 1, .symbol = 1, .type = type}},
    };
    REQUIRE_THROWS_WITH(read_test_object(builder.build(), "xdp"),
                        Catch::Matchers::ContainsSubstring("targets LDDW continuation slot at location 1"));
}

// A subprogram is linked into its callers from any section, so an unresolved relocation in it must fail the load of
// every caller, not only of its own section; otherwise the caller is verified with the code as the file encodes it.
// A relocation on an instruction that is neither a call nor a load is never applied.
TEST_CASE("ELF loader rejects a caller of a subprogram with unresolved symbols", "[elf][hardening]") {
    const TestObjectBuilder builder{
        .sections =
            {
                {.name = "socket",
                 .insts = {EbpfInst{.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = -1}, test_mov_r0_0,
                           test_exit}},
                {.name = ".text", .insts = {test_mov_r0_0, test_exit}},
            },
        .symbols = {{.name = "entry", .section = 0}, {.name = "sub", .section = 1}, {.name = "unknown"}},
        .relocations =
            {
                {.section = 0, .instruction = 0, .symbol = 1, .type = R_BPF_64_32_TYPE},
                {.section = 1, .instruction = 0, .symbol = 2, .type = R_BPF_64_32_TYPE},
            },
    };
    const std::string object = builder.build();
    REQUIRE_THROWS_WITH(read_test_object(object, ".text"), Catch::Matchers::ContainsSubstring("Unresolved symbols"));
    REQUIRE_THROWS_WITH(read_test_object(object, "socket"),
                        Catch::Matchers::ContainsSubstring("Unresolved symbols found in subprogram sub"));
}

// With no section filter every program is returned, so a link error in any of them must fail the load.
TEST_CASE("ELF loader rejects a link error without a section filter", "[elf][hardening]") {
    // The call designates .text + 8 (a REL entry carries the addend in imm, as (imm + 1) * 8 bytes), where no
    // function starts.
    const TestObjectBuilder builder{
        .sections =
            {
                {.name = "socket",
                 .insts = {EbpfInst{.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = 0}, test_mov_r0_0,
                           test_exit}},
                {.name = ".text", .insts = {test_mov_r0_0, test_mov_r0_0, test_exit}},
            },
        .symbols = {{.name = "entry", .section = 0}, {.name = "sub", .section = 1}},
        .relocations = {{.section = 0, .instruction = 0, .symbol = 1, .type = R_BPF_64_32_TYPE}},
    };
    const std::string object = builder.build();
    REQUIRE_THROWS_WITH(read_test_object(object, "socket"), Catch::Matchers::ContainsSubstring("Subprogram not found"));
    REQUIRE_THROWS_WITH(read_test_object(object, ""), Catch::Matchers::ContainsSubstring("Subprogram not found"));
    REQUIRE(read_test_object(object, ".text").size() == 1);
}

// A name is stored in the file once, and each section header or symbol that designates it gets a copy of its
// own, so names of any length let a file cost the number of its entries times the length of one name
// (ANT-2026-QZBGDFRW). The limit is on the names that are used: a long string that nothing designates costs
// nothing.
TEST_CASE("ELF loader bounds the length of section and symbol names", "[elf][hardening]") {
    constexpr size_t limit = 4096;
    const auto object_with = [](const std::string& section_name, const std::string& symbol_name) {
        return TestObjectBuilder{
            .sections = {{.name = section_name, .insts = {test_mov_r0_0, test_exit}}},
            .symbols = {{.name = "entry", .section = 0}, {.name = symbol_name}},
        }
            .build();
    };
    const std::string longest(limit, 'n');
    const std::string too_long(limit + 1, 'n');

    REQUIRE(read_test_object(object_with("socket", "unused"), "socket").size() == 1);
    REQUIRE(read_test_object(object_with(longest, "unused"), longest).size() == 1);
    REQUIRE(read_test_object(object_with("socket", longest), "socket").size() == 1);

    REQUIRE_THROWS_WITH(read_test_object(object_with(too_long, "unused"), ""),
                        Catch::Matchers::ContainsSubstring("has a section name longer than 4096 bytes"));
    // The symbol is used by nothing, but reading the symbol table reads its name.
    REQUIRE_THROWS_WITH(read_test_object(object_with("socket", too_long), "socket"),
                        Catch::Matchers::ContainsSubstring("has a symbol name longer than 4096 bytes"));
}

// .BTF.ext names the section of each CO-RE relocation and line info record, and nothing else, so the records of two
// executable sections with the same name cannot be told apart. Such an object is rejected rather than having the
// records of one section patched into the other, or dropped.
TEST_CASE("ELF loader rejects executable sections that share a name", "[elf][core][hardening]") {
    const std::vector<EbpfInst> code{EbpfInst{.opcode = CORE_TEST_MOV64_IMM, .imm = -1},
                                     EbpfInst{.opcode = INST_OP_EXIT}};
    CoreObject object{
        .sections = {{"xdp", code, {{"first", 0}}}, {"xdp", code, {{"second", 0}}}},
        .core_section = "xdp",
        .relocations = {{0, CORE_FIELD_BYTE_OFFSET}},
    };
    REQUIRE_THROWS_WITH(read_core_object(object, "xdp"),
                        Catch::Matchers::ContainsSubstring("Duplicate executable section name xdp"));
    REQUIRE_THROWS_WITH(read_core_object(object, ""),
                        Catch::Matchers::ContainsSubstring("Duplicate executable section name xdp"));

    // Distinct names load.
    object.sections[1].name = "socket";
    REQUIRE(read_core_object(object, "xdp").size() == 1);
}

// A CO-RE relocation patches only what libbpf's bpf_core_patch_insn() patches: the immediate of an ALU instruction or
// of a plain lddw, and the offset of a load or store. Anything else fails the load there, and patching it here would
// analyze a program that is never loaded. A patched jump could, for one, land on code whose checks relied on the
// jump targets collected before.
TEST_CASE("CO-RE relocation is rejected on an instruction libbpf does not patch", "[elf][core][hardening]") {
    constexpr EbpfInst exit{.opcode = INST_OP_EXIT};
    constexpr EbpfInst mov{.opcode = CORE_TEST_MOV64_IMM, .imm = -1};
    constexpr EbpfInst load{.opcode = INST_CLS_LDX | INST_MODE_MEM | INST_SIZE_W, .dst = 0, .src = 1};
    constexpr uint32_t CORE_FIELD_BYTE_SIZE = 1;
    const auto object = [&](const EbpfInst relocated, const uint32_t kind = CORE_FIELD_BYTE_OFFSET) {
        return CoreObject{
            .sections = {{"xdp", {relocated, mov, mov, mov, mov, exit}, {{"prog", 0}}}},
            .core_section = "xdp",
            .relocations = {{0, kind}},
        };
    };
    const auto rejects = [&](const CoreObject& o, const std::string& why) {
        REQUIRE_THROWS_WITH(read_core_object(o, "xdp"), Catch::Matchers::ContainsSubstring(why));
    };

    SECTION("patched forms") {
        CHECK(read_core_object(object(mov), "xdp")[0].prog[0].imm == 4);
        CHECK(read_core_object(object(load), "xdp")[0].prog[0].offset == 4);
    }
    SECTION("jumps and calls") {
        rejects(object({.opcode = INST_OP_JA32}), "cannot be relocated");
        rejects(object({.opcode = INST_OP_JA16}), "cannot be relocated");
        rejects(object({.opcode = INST_CLS_JMP | (0x1 << 4), .dst = 1}), "cannot be relocated"); // JEQ imm
        rejects(object({.opcode = INST_OP_CALL, .imm = 1}), "cannot be relocated");
        rejects(object(exit), "cannot be relocated");
    }
    SECTION("an ALU instruction with a register operand") {
        rejects(object({.opcode = INST_CLS_ALU64 | INST_ALU_OP_MOV | INST_SRC_REG, .dst = 0, .src = 1}),
                "without an immediate operand");
    }
    SECTION("a load with a relocation that is not a byte offset") {
        rejects(object(load, CORE_FIELD_BYTE_SIZE), "other than a field byte offset");
    }
    SECTION("an lddw with a pseudo source") {
        CoreObject o = object({.opcode = INST_OP_LDDW_IMM, .dst = 1, .src = INST_LD_MODE_MAP_FD});
        o.sections[0].insts[1] = {};
        rejects(o, "not a plain LDDW");
    }
}

// The loader folds the load of a known extern into a constant before CO-RE relocations are applied. A relocation
// of that load would then overwrite the constant, whereas libbpf patches the offset of the load.
TEST_CASE("CO-RE relocation is rejected on an instruction another relocation rewrote", "[elf][core][hardening]") {
    constexpr EbpfInst lddw{.opcode = INST_OP_LDDW_IMM, .dst = 2};
    constexpr EbpfInst load{.opcode = INST_CLS_LDX | INST_MODE_MEM | INST_SIZE_W, .dst = 0, .src = 2};
    CoreObject object{
        .sections = {{"xdp", {lddw, {}, load, EbpfInst{.opcode = INST_OP_EXIT}}, {{"prog", 0}}}},
        .core_section = "xdp",
        .relocations = {{2 * sizeof(EbpfInst), CORE_FIELD_BYTE_OFFSET}},
        .extern_relocations = {0},
    };
    REQUIRE_THROWS_WITH(read_core_object(object, "xdp"),
                        Catch::Matchers::ContainsSubstring("an instruction that another relocation rewrote"));

    // Without the CO-RE relocation the load is folded, and without the extern it is relocated.
    object.relocations.clear();
    CHECK(read_core_object(object, "xdp")[0].prog[2] != load);
    object.relocations = {{2 * sizeof(EbpfInst), CORE_FIELD_BYTE_OFFSET}};
    object.extern_relocations.clear();
    CHECK(read_core_object(object, "xdp")[0].prog[2].offset == 4);
}

// Linking appends a copy of each callee to its caller, so a function called from another one in the same section is
// held by both programs. A CO-RE relocation of its code must show in both copies.
TEST_CASE("CO-RE relocation patches every program holding the instruction", "[elf][core]") {
    // main: call sub; exit. sub: r0 = -1; exit.
    const CoreObject object{
        .sections = {{"xdp",
                      {EbpfInst{.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = 1},
                       EbpfInst{.opcode = INST_OP_EXIT}, EbpfInst{.opcode = CORE_TEST_MOV64_IMM, .imm = -1},
                       EbpfInst{.opcode = INST_OP_EXIT}},
                      {{"main", 0}, {"sub", 2}}}},
        .core_section = "xdp",
        .relocations = {{2 * sizeof(EbpfInst), CORE_FIELD_BYTE_OFFSET}},
    };

    const auto main_programs = read_core_object(object, "xdp", "main");
    REQUIRE(main_programs.size() == 1);
    REQUIRE(main_programs[0].prog.size() == 4);
    CHECK(main_programs[0].prog[2].imm == 4);

    const auto sub_programs = read_core_object(object, "xdp", "sub");
    REQUIRE(sub_programs.size() == 1);
    REQUIRE(sub_programs[0].prog.size() == 2);
    CHECK(sub_programs[0].prog[0].imm == 4);
}

// Unresolved relocations are stored without their names and only the first few are reported, so a file with many
// entries against a long name costs memory and output linear in its size. Every entry still fails the load.
TEST_CASE("ELF loader bounds the report of unresolved symbols", "[elf][hardening]") {
    const std::string long_name(4096, 'x'); // The longest name the loader accepts.
    // One unresolved entry per instruction: an instruction may be relocated only once.
    std::vector<EbpfInst> socket_insts(1000, test_mov_r0_0);
    socket_insts.push_back(test_exit);
    TestObjectBuilder builder{
        .sections =
            {
                {.name = "socket", .insts = socket_insts},
                {.name = "xdp", .insts = {test_mov_r0_0, test_exit}},
                {.name = "tc", .insts = {test_mov_r0_0, test_exit}},
            },
        .symbols = {{.name = "entry", .section = 0},
                    {.name = "other", .section = 1},
                    {.name = "clean", .section = 2},
                    {.name = long_name}},
    };
    for (size_t i = 0; i < 1000; i++) {
        builder.relocations.push_back({.section = 0, .instruction = i, .symbol = 3, .type = R_BPF_64_32_TYPE});
    }
    builder.relocations.push_back({.section = 1, .instruction = 0, .symbol = 3, .type = R_BPF_64_32_TYPE});
    const std::string object = builder.build();

    std::ostringstream captured;
    std::streambuf* const original = std::cerr.rdbuf(captured.rdbuf());
    std::string socket_error;
    try {
        read_test_object(object, "socket");
    } catch (const std::exception& e) {
        socket_error = e.what();
    }
    const std::string socket_report = captured.str();
    captured.str("");
    std::string xdp_error;
    try {
        read_test_object(object, "xdp");
    } catch (const std::exception& e) {
        xdp_error = e.what();
    }
    const std::string xdp_report = captured.str();
    std::cerr.rdbuf(original);

    REQUIRE_THAT(socket_error, Catch::Matchers::ContainsSubstring("Unresolved symbols found."));
    REQUIRE(socket_report.size() < long_name.size());
    REQUIRE_THAT(socket_report, Catch::Matchers::ContainsSubstring("... and 984 more unresolved symbols"));
    REQUIRE_THAT(xdp_error, Catch::Matchers::ContainsSubstring("Unresolved symbols found."));
    REQUIRE_THAT(xdp_report, !Catch::Matchers::ContainsSubstring("more unresolved symbols"));
    REQUIRE(read_test_object(object, "tc").size() == 1);
}

// A load error is copied to every program of its section, and it can quote a name of any length from the
// file. Kept whole, a file of many small functions and one long name would cost their product
// (ANT-2026-2KVD254D).
TEST_CASE("ELF loader bounds the load error it keeps for each program", "[elf][hardening]") {
    // Longer than the error that is kept, and a length that any loader of names accepts.
    const std::string long_name(4096, 'x');
    constexpr size_t longest_kept = 1024 + 3; // The bound, and the dots that mark a cut.
    // 64 two-instruction functions in one section. The first calls .text + 8, where no function starts.
    constexpr size_t function_count = 64;
    std::vector<EbpfInst> socket_insts;
    TestObjectBuilder builder{
        .sections = {{.name = "socket"}, {.name = ".text", .insts = {test_mov_r0_0, test_mov_r0_0, test_exit}}}};
    for (size_t i = 0; i < function_count; i++) {
        builder.symbols.push_back({.name = "f" + std::to_string(i), .section = 0, .value = socket_insts.size() * 8});
        socket_insts.push_back(i == 0 ? EbpfInst{.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = 0}
                                      : test_mov_r0_0);
        socket_insts.push_back(test_exit);
    }
    builder.sections[0].insts = socket_insts;
    builder.symbols.push_back({.name = long_name, .section = 1});
    builder.relocations.push_back({.section = 0, .instruction = 0, .symbol = function_count, .type = R_BPF_64_32_TYPE});
    const std::string object = builder.build();

    // The one-shot reader reports the error whole: it holds one copy.
    REQUIRE_THROWS_WITH(read_test_object(object, "socket"), Catch::Matchers::ContainsSubstring(long_name));

    const std::filesystem::path path = std::filesystem::temp_directory_path() /
                                       ("prevail-load-error-" + std::to_string(std::random_device{}()) + ".o");
    write_file_bytes(path, std::vector<uint8_t>(object.begin(), object.end()));
    ElfObject elf{path.string(), {}, &g_ebpf_platform_linux};
    std::string error;
    try {
        elf.get_programs("socket");
    } catch (const std::exception& e) {
        error = e.what();
    }
    std::size_t rejected = 0;
    for (const ElfProgramInfo& program : elf.list_programs()) {
        if (program.section_name == "socket") {
            REQUIRE(program.reject_load);
            REQUIRE_THAT(program.reject_load_reason, Catch::Matchers::StartsWith("Subprogram not found: xxxx"));
            rejected++;
        }
        REQUIRE(program.reject_load_reason.size() <= longest_kept);
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);

    REQUIRE(rejected == function_count);
    REQUIRE_THAT(error, Catch::Matchers::StartsWith("Subprogram not found: xxxx"));
    REQUIRE(error.size() <= longest_kept);
}

namespace {
struct TableLookupObject {
    std::string relocation_name = ".relxdp";
    std::string relocated_section = "xdp"; ///< The section the relocation table's sh_info names.
    bool link_to_symbol_table = true;      ///< Whether the relocation table's sh_link names the symbol table.
    bool second_relocation_table = false;  ///< Add another table for the same section.
    bool decoy_symtab = false;             ///< Put a PROGBITS section named .symtab before the symbol table.

    /// Two programs, in xdp and socket, each "r1 = m ll; r0 = 0; exit", with one relocation of the LDDW against the
    /// legacy map m.
    [[nodiscard]]
    std::string build() const {
        constexpr uint8_t MOV64_IMM = INST_CLS_ALU64 | INST_ALU_OP_MOV | INST_SRC_IMM;
        constexpr uint32_t map_record[5] = {1, 4, 8, 16, 0}; // hash map, key_size 4, value_size 8, max_entries 16.
        const std::vector<EbpfInst> insts{EbpfInst{.opcode = INST_OP_LDDW_IMM, .dst = 1}, EbpfInst{},
                                          EbpfInst{.opcode = MOV64_IMM}, EbpfInst{.opcode = INST_OP_EXIT}};

        ELFIO::elfio writer;
        writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
        writer.set_os_abi(ELFIO::ELFOSABI_NONE);
        writer.set_type(ELFIO::ET_REL);
        writer.set_machine(ELFIO::EM_BPF);
        const auto add_section = [&](const std::string& name, const ELFIO::Elf_Xword flags, const void* data,
                                     const size_t size) {
            ELFIO::section* sec = writer.sections.add(name);
            sec->set_type(ELFIO::SHT_PROGBITS);
            sec->set_flags(flags);
            sec->set_addr_align(8);
            sec->set_data(static_cast<const char*>(data), size);
            return sec;
        };
        ELFIO::section* maps_sec =
            add_section("maps", ELFIO::SHF_ALLOC | ELFIO::SHF_WRITE, map_record, sizeof(map_record));
        const size_t code_size = insts.size() * sizeof(EbpfInst);
        ELFIO::section* xdp_sec = add_section("xdp", ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR, insts.data(), code_size);
        ELFIO::section* socket_sec =
            add_section("socket", ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR, insts.data(), code_size);
        if (decoy_symtab) {
            add_section(".symtab", 0, map_record, sizeof(map_record));
        }

        ELFIO::section* str_sec = writer.sections.add(".strtab");
        str_sec->set_type(ELFIO::SHT_STRTAB);
        ELFIO::string_section_accessor str_writer(str_sec);
        ELFIO::section* sym_sec = writer.sections.add(".symtab");
        sym_sec->set_type(ELFIO::SHT_SYMTAB);
        sym_sec->set_addr_align(8);
        sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
        sym_sec->set_link(str_sec->get_index());
        sym_sec->set_info(1); // First global symbol.
        ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);
        const auto map_sym = sym_writer.add_symbol(str_writer, "m", 0, sizeof(map_record), ELFIO::STB_GLOBAL,
                                                   ELFIO::STT_OBJECT, 0, maps_sec->get_index());
        sym_writer.add_symbol(str_writer, "xdp_prog", 0, code_size, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                              xdp_sec->get_index());
        sym_writer.add_symbol(str_writer, "socket_prog", 0, code_size, ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                              socket_sec->get_index());

        const auto add_relocation_table = [&](const std::string& name) {
            ELFIO::section* rel_sec = writer.sections.add(name);
            rel_sec->set_type(ELFIO::SHT_REL);
            rel_sec->set_addr_align(8);
            rel_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_REL));
            rel_sec->set_link(link_to_symbol_table ? sym_sec->get_index() : str_sec->get_index());
            rel_sec->set_info(relocated_section == "xdp" ? xdp_sec->get_index() : socket_sec->get_index());
            ELFIO::relocation_section_accessor(writer, rel_sec).add_entry(0, map_sym, R_BPF_64_64_TYPE);
        };
        add_relocation_table(relocation_name);
        if (second_relocation_table) {
            add_relocation_table(relocation_name + ".copy");
        }

        std::ostringstream out_stream;
        writer.save(out_stream);
        return out_stream.str();
    }
};

/// Whether the LDDW of the program in `section` was relocated to the map.
bool loads_map(const std::string& object, const std::string& section) {
    std::istringstream in_stream(object);
    const auto programs = read_elf(in_stream, "memory", section, "", VerifierOptions{}, &g_ebpf_platform_linux);
    REQUIRE(programs.size() == 1);
    return programs[0].prog[0].src == INST_LD_MODE_MAP_FD;
}
} // namespace

// The symbol table and each section's relocation table are the sections the ELF headers designate (sh_type, sh_info,
// sh_link), whatever their names, so the program loaded is the one readelf and objdump show.
TEST_CASE("ELF loader finds the symbol and relocation tables by their headers", "[elf][hardening]") {
    REQUIRE(loads_map(TableLookupObject{}.build(), "xdp"));
    REQUIRE_FALSE(loads_map(TableLookupObject{}.build(), "socket"));

    // A table with a name that does not follow the .rel<section> convention still applies.
    REQUIRE(loads_map(TableLookupObject{.relocation_name = ".rel.custom"}.build(), "xdp"));

    // A table named after one section applies to the one its sh_info names.
    const std::string misnamed = TableLookupObject{.relocated_section = "socket"}.build();
    REQUIRE_FALSE(loads_map(misnamed, "xdp"));
    REQUIRE(loads_map(misnamed, "socket"));

    // A non-symbol-table section named .symtab is not the symbol table.
    REQUIRE(loads_map(TableLookupObject{.decoy_symtab = true}.build(), "xdp"));

    std::istringstream unlinked(TableLookupObject{.link_to_symbol_table = false}.build());
    REQUIRE_THROWS_WITH(read_elf(unlinked, "memory", "xdp", "", VerifierOptions{}, &g_ebpf_platform_linux),
                        Catch::Matchers::ContainsSubstring("is not linked to the symbol table"));
    std::istringstream two_tables(TableLookupObject{.second_relocation_table = true}.build());
    REQUIRE_THROWS_WITH(read_elf(two_tables, "memory", "xdp", "", VerifierOptions{}, &g_ebpf_platform_linux),
                        Catch::Matchers::ContainsSubstring("Multiple relocation sections for section xdp"));
}

namespace {
/// BTF that declares functions in .ksyms and variables in .kconfig.
std::string btf_of_externs(const std::vector<std::string>& ksyms_functions,
                           const std::vector<std::string>& kconfig_variables) {
    libbtf::btf_type_data btf;
    const auto int_id = btf.append(libbtf::btf_kind_int{.name = "int",
                                                        .size_in_bytes = 4,
                                                        .offset_from_start_in_bits = 0,
                                                        .field_width_in_bits = 32,
                                                        .is_signed = true});
    const auto prototype = btf.append(libbtf::btf_kind_function_prototype{.return_type = int_id});
    std::vector<libbtf::btf_kind_data_member> ksyms;
    for (const std::string& name : ksyms_functions) {
        const auto type = btf.append(
            libbtf::btf_kind_function{.name = name, .linkage = libbtf::BTF_LINKAGE_EXTERN, .type = prototype});
        ksyms.push_back({.type = type, .offset = 0, .size = 0});
    }
    std::vector<libbtf::btf_kind_data_member> kconfig;
    for (const std::string& name : kconfig_variables) {
        const auto type =
            btf.append(libbtf::btf_kind_var{.name = name, .type = int_id, .linkage = libbtf::BTF_LINKAGE_EXTERN});
        kconfig.push_back({.type = type, .offset = 0, .size = 4});
    }
    if (!ksyms.empty()) {
        btf.append(libbtf::btf_kind_data_section{.name = ".ksyms", .members = ksyms, .size = 0});
    }
    if (!kconfig.empty()) {
        btf.append(libbtf::btf_kind_data_section{.name = ".kconfig", .members = kconfig, .size = 0});
    }
    const auto bytes = btf.to_bytes();
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}
} // namespace

// Nothing is known of what a call of an unresolved extern runs. In particular it may dereference its arguments, so no
// contract can stand for it, and a weak binding only says that the loader goes on if the function is missing. libbpf
// finds an extern by the BTF section that lists it, whatever its name is, so its name must not select a helper.
TEST_CASE("ELF loader rejects a call of an extern that the platform does not resolve", "[elf][hardening]") {
    const auto load_call = [](const std::string& name, const bool weak, const std::string& btf) {
        TestObjectBuilder builder{
            .sections = {{.name = "xdp",
                          .insts = {EbpfInst{.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = -1}, test_mov_r0_0,
                                    test_exit}}},
            .symbols = {{.name = "prog", .section = 0}, {.name = name, .weak = weak}},
            .relocations = {{.section = 0, .instruction = 0, .symbol = 1, .type = R_BPF_64_32_TYPE}},
        };
        if (!btf.empty()) {
            builder.sections.push_back({.name = ".BTF", .data = btf});
        }
        return read_test_object(builder.build(), "xdp");
    };
    const auto unresolved = Catch::Matchers::ContainsSubstring("Unresolved symbols found");
    const bool weak = GENERATE(false, true);
    CAPTURE(weak);

    REQUIRE_THROWS_WITH(load_call("mystery", weak, ""), unresolved);
    REQUIRE_THROWS_WITH(load_call("mystery", weak, btf_of_externs({"mystery"}, {})), unresolved);
    // libbpf ignores the suffix after ___, so this is a function that the platform may well know.
    REQUIRE_THROWS_WITH(
        load_call("bpf_map_sum_elem_count___x", weak, btf_of_externs({"bpf_map_sum_elem_count___x"}, {})), unresolved);
    REQUIRE_THROWS_WITH(load_call("bpf_ktime_get_ns", weak, btf_of_externs({"bpf_ktime_get_ns"}, {})), unresolved);
    REQUIRE_THROWS_WITH(load_call("bpf_ktime_get_ns", weak, btf_of_externs({}, {"bpf_ktime_get_ns"})), unresolved);
    // Two externs of one name: which one the loader takes is not known.
    REQUIRE_THROWS_WITH(load_call("bpf_map_sum_elem_count", weak,
                                  btf_of_externs({"bpf_map_sum_elem_count"}, {"bpf_map_sum_elem_count"})),
                        unresolved);

    REQUIRE(load_call("bpf_map_sum_elem_count", weak, btf_of_externs({"bpf_map_sum_elem_count"}, {})).size() == 1);
    REQUIRE(load_call("bpf_ktime_get_ns", weak, "").size() == 1);
}

// The loader that resolves an extern symbol writes its address into the lddw that loads it, so the analysis may not
// take the placeholder the ELF loader writes there as its value; otherwise a test of the address prunes the code it
// guards, which is then never verified. That goes for a weak extern that the platform does not resolve, too: the loader
// may know it.
TEST_CASE("ELF loader treats the address of an unresolved extern as an unknown number", "[elf][hardening]") {
    SECTION("code guarded by a test of the address is verified") {
        // r6 = r1; r1 = &ksym_var ll; if r1 == 0 goto +3; r0 = *(u64 *)(r6 + 4096); *(u64 *)(r10 + 8) = r0; exit;
        // r0 = 0; exit. The guarded block reads past the context and writes above the stack frame.
        const TestObjectBuilder builder{
            .sections =
                {{.name = "xdp",
                  .insts =
                      {
                          EbpfInst{.opcode = INST_CLS_ALU64 | INST_ALU_OP_MOV | INST_SRC_REG, .dst = 6, .src = 1},
                          EbpfInst{.opcode = INST_OP_LDDW_IMM, .dst = 1},
                          EbpfInst{},
                          EbpfInst{.opcode = INST_CLS_JMP | (0x1 << 4), .dst = 1, .offset = 3}, // if r1 == 0
                          EbpfInst{.opcode = INST_CLS_LDX | INST_MODE_MEM | INST_SIZE_DW,
                                   .dst = 0,
                                   .src = 6,
                                   .offset = 4096},
                          EbpfInst{
                              .opcode = INST_CLS_STX | INST_MODE_MEM | INST_SIZE_DW, .dst = 10, .src = 0, .offset = 8},
                          test_exit,
                          test_mov_r0_0,
                          test_exit,
                      }}},
            .symbols = {{.name = "prog", .section = 0}, {.name = "ksym_var"}},
            .relocations = {{.section = 0, .instruction = 1, .symbol = 1, .type = R_BPF_64_64_TYPE}},
        };
        const auto programs = read_test_object(builder.build(), "xdp");
        REQUIRE(programs.size() == 1);
        REQUIRE(programs[0].info.extern_address_offsets == std::set<size_t>{1});

        const VerifierOptions options{};
        const auto sequence = unmarshal(programs[0], options);
        REQUIRE(std::holds_alternative<InstructionSeq>(sequence));
        const auto& [label, load, _] = std::get<InstructionSeq>(sequence).at(1);
        REQUIRE(load == Instruction{LoadPseudo{.dst = Reg{1}, .addr = {.kind = PseudoAddress::Kind::EXTERN_ADDR}}});
        const ThreadLocalGuard guard;
        REQUIRE_FALSE(
            verify(Program::from_sequence(std::get<InstructionSeq>(sequence), programs[0].info, options), options));
    }

    SECTION("strong and weak data symbols") {
        ElfObject elf{"ebpf-samples/cilium-ebpf/ksym-el.elf", {}, &g_ebpf_platform_linux};
        // lddw r1, bpf_init (GLOBAL) at 0; lddw r1, bpf_trace_run1 (WEAK) at 17.
        const auto& ksym_test = elf.get_programs("socket", "ksym_test");
        REQUIRE(ksym_test.size() == 1);
        REQUIRE(ksym_test[0].info.extern_address_offsets == std::set<size_t>{0, 17});
        const auto& ksym_missing_test = elf.get_programs("socket", "ksym_missing_test");
        REQUIRE(ksym_missing_test.size() == 1);
        REQUIRE_FALSE(ksym_missing_test[0].info.extern_address_offsets.empty());
    }

    SECTION("a weak kernel function that the platform does not resolve") {
        const TestObjectBuilder builder{
            .sections = {{.name = "xdp",
                          .insts = {EbpfInst{.opcode = INST_OP_LDDW_IMM, .dst = 1}, EbpfInst{}, test_mov_r0_0,
                                    test_exit}},
                         {.name = ".BTF", .data = btf_of_externs({"mystery"}, {})}},
            .symbols = {{.name = "prog", .section = 0}, {.name = "mystery", .weak = true}},
            .relocations = {{.section = 0, .instruction = 0, .symbol = 1, .type = R_BPF_64_64_TYPE}},
        };
        const auto programs = read_test_object(builder.build(), "xdp");
        REQUIRE(programs.size() == 1);
        REQUIRE(programs[0].info.extern_address_offsets == std::set<size_t>{0});
    }

    SECTION("the load of a folded configuration constant still loads the extern's address") {
        ElfObject elf{"ebpf-samples/cilium-ebpf/kconfig-el.elf", {}, &g_ebpf_platform_linux};
        const auto& programs = elf.get_programs("socket", "kconfig");
        REQUIRE(programs.size() == 1);
        // lddw r1, LINUX_KERNEL_VERSION at 1, followed by the folded constant.
        REQUIRE(programs[0].prog.at(1).opcode == INST_OP_LDDW_IMM);
        REQUIRE(programs[0].info.extern_address_offsets.contains(1));
        REQUIRE(programs[0].prog.at(3) ==
                EbpfInst{.opcode = INST_CLS_ALU | INST_ALU_OP_MOV | INST_SRC_IMM, .dst = 1, .imm = 394752});
    }
}

namespace {
/// A local call without a relocation entry, to the instruction imm + 1 ahead of it in the section.
constexpr EbpfInst test_call_local(const int32_t imm) {
    return {.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = imm};
}

constexpr EbpfInst test_mov_r0(const int32_t imm) {
    return {.opcode = INST_CLS_ALU64 | INST_ALU_OP_MOV | INST_SRC_IMM, .imm = imm};
}
} // namespace

// A program is the code from its FUNC symbol to the next one, whatever its control flow reaches. Extending it over
// the code its calls and jumps reach stores N functions that each call (or run into) a later one as N overlapping
// copies of the rest of the section, which is quadratic in the size of the object. A local call brings in its
// callee alone, whether the callee lies ahead of the caller or behind it.
TEST_CASE("ELF loader does not extend a program past the next FUNC symbol", "[elf][hardening]") {
    const TestObjectBuilder builder{
        .sections =
            {
                {.name = ".text",
                 .insts = {test_call_local(4), test_exit,                   // f0 calls f2
                           test_mov_r0_0, test_mov_r0_0, test_exit,         // f1
                           test_mov_r0_0, test_exit,                        // f2
                           test_mov_r0_0, test_call_local(-4), test_exit}}, // f3 calls f2
            },
        .symbols = {{.name = "f0", .section = 0, .value = 0},
                    {.name = "f1", .section = 0, .value = 2 * sizeof(EbpfInst)},
                    {.name = "f2", .section = 0, .value = 5 * sizeof(EbpfInst)},
                    {.name = "f3", .section = 0, .value = 7 * sizeof(EbpfInst)}},
    };
    const auto programs = read_test_object(builder.build(), ".text");
    REQUIRE(programs.size() == 4);
    REQUIRE(programs[0].prog == std::vector{test_call_local(1), test_exit, test_mov_r0_0, test_exit});
    REQUIRE(programs[1].prog == std::vector{test_mov_r0_0, test_mov_r0_0, test_exit});
    REQUIRE(programs[2].prog == std::vector{test_mov_r0_0, test_exit});
    REQUIRE(programs[3].prog == std::vector{test_mov_r0_0, test_call_local(1), test_exit, test_mov_r0_0, test_exit});
}

// A known extern's load is folded into a constant only if every path reaches it through the lddw of the extern's
// address. A local call from another function can enter at the load, with any value in the address register.
TEST_CASE("ELF loader keeps an extern load that another function calls into", "[elf][hardening]") {
    constexpr EbpfInst lddw{.opcode = INST_OP_LDDW_IMM, .dst = 2};
    constexpr EbpfInst load{.opcode = INST_CLS_LDX | INST_MODE_MEM | INST_SIZE_W, .dst = 0, .src = 2};
    const bool caller_first = GENERATE(true, false);
    const size_t entry = GENERATE(0, 1, 2); // The lddw, its second slot, or the load.
    CAPTURE(caller_first, entry);

    const size_t caller = caller_first ? 0 : 4;
    const size_t callee = caller_first ? 2 : 0;
    std::vector<EbpfInst> insts(6, test_exit);
    insts[caller] = test_call_local(static_cast<int32_t>(callee + entry) - static_cast<int32_t>(caller) - 1);
    insts[callee] = lddw;
    insts[callee + 1] = {};
    insts[callee + 2] = load;
    const TestObjectBuilder builder{
        .sections = {{.name = ".text", .insts = insts}},
        .symbols = {{.name = "caller", .section = 0, .value = caller * sizeof(EbpfInst)},
                    {.name = "callee", .section = 0, .value = callee * sizeof(EbpfInst)},
                    {.name = "LINUX_KERNEL_VERSION"}},
        .relocations = {{.section = 0, .instruction = callee, .symbol = 2, .type = R_BPF_64_64_TYPE}},
    };
    const auto programs = read_test_object(builder.build(), ".text");
    REQUIRE(programs.size() == 2);
    const bool load_is_folded = entry == 0;
    for (const RawProgram& program : programs) {
        CAPTURE(program.function_name);
        // Linking puts the callee after the caller's two instructions.
        const size_t callee_start = program.function_name == "caller" ? 2 : 0;
        CHECK((program.prog.at(callee_start + 2) != load) == load_is_folded);
    }
}

// Since a program ends at the next FUNC symbol, control may leave it only by exit or by a call, as Linux requires of
// each subprogram. Otherwise it would run into whatever code linking places after it, which is a callee rather than
// the code that follows in the section.
TEST_CASE("ELF loader rejects control flow that runs out of a function", "[elf][hardening]") {
    const EbpfInst call_sub{.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = -1};

    SECTION("falling through into the next function") {
        const TestObjectBuilder builder{
            .sections = {{.name = ".text", .insts = {test_mov_r0_0, test_mov_r0_0, test_exit}}},
            .symbols = {{.name = "f0", .section = 0, .value = 0},
                        {.name = "f1", .section = 0, .value = sizeof(EbpfInst)}},
        };
        REQUIRE_THROWS_WITH(
            read_test_object(builder.build(), ".text"),
            Catch::Matchers::ContainsSubstring("Function f0 in section .text falls through into function f1"));
    }

    SECTION("jumping into the next function") {
        const TestObjectBuilder builder{
            .sections = {{.name = ".text",
                          .insts = {EbpfInst{.opcode = INST_OP_JA16, .offset = 1}, test_exit, test_mov_r0_0,
                                    test_exit}}},
            .symbols = {{.name = "f0", .section = 0, .value = 0},
                        {.name = "f1", .section = 0, .value = 2 * sizeof(EbpfInst)}},
        };
        REQUIRE_THROWS_WITH(read_test_object(builder.build(), ".text"),
                            Catch::Matchers::ContainsSubstring("Function f0 in section .text jumps into function f1"));
    }

    SECTION("falling off the end of the section into a callee") {
        const TestObjectBuilder builder{
            .sections = {{.name = "socket", .insts = {call_sub, test_mov_r0_0}},
                         {.name = ".text", .insts = {test_mov_r0_0, test_exit}}},
            .symbols = {{.name = "entry", .section = 0}, {.name = "sub", .section = 1}},
            .relocations = {{.section = 0, .instruction = 0, .symbol = 1, .type = R_BPF_64_32_TYPE}},
        };
        REQUIRE_THROWS_WITH(
            read_test_object(builder.build(), "socket"),
            Catch::Matchers::ContainsSubstring("Function entry in section socket falls through out of the section"));
    }

    SECTION("calling a function that runs out of its code") {
        // sub falls through into last; entry calls sub, other calls last.
        const TestObjectBuilder builder{
            .sections = {{.name = "socket", .insts = {call_sub, test_exit}},
                         {.name = "xdp", .insts = {call_sub, test_exit}},
                         {.name = ".text", .insts = {test_mov_r0_0, test_mov_r0_0, test_exit}}},
            .symbols = {{.name = "entry", .section = 0},
                        {.name = "other", .section = 1},
                        {.name = "sub", .section = 2, .value = 0},
                        {.name = "last", .section = 2, .value = sizeof(EbpfInst)}},
            .relocations = {{.section = 0, .instruction = 0, .symbol = 2, .type = R_BPF_64_32_TYPE},
                            {.section = 1, .instruction = 0, .symbol = 3, .type = R_BPF_64_32_TYPE}},
        };
        const std::string object = builder.build();
        REQUIRE_THROWS_WITH(read_test_object(object, "socket"),
                            Catch::Matchers::ContainsSubstring("Function sub in section .text falls through"));
        REQUIRE(read_test_object(object, "xdp").size() == 1);
    }
}

// A function ends where its symbol says it does. A loader that goes by the symbol table takes st_size bytes of
// it and links its callees directly behind them, so code that follows in the section is not what a function
// that runs off its end runs into (ANT-2026-VLJ42M08).
TEST_CASE("ELF loader ends a function at the size its symbol declares", "[elf][hardening]") {
    const EbpfInst call_sub{.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = -1};
    constexpr ELFIO::Elf_Xword two = 2 * sizeof(EbpfInst);

    SECTION("falling off the declared end into code of no function") {
        // entry is `call sub; r0 = 0`, followed by `r0 = 0; exit` that no symbol covers.
        const TestObjectBuilder builder{
            .sections = {{.name = "socket", .insts = {call_sub, test_mov_r0_0, test_mov_r0_0, test_exit}},
                         {.name = ".text", .insts = {test_mov_r0_0, test_exit}}},
            .symbols = {{.name = "entry", .section = 0, .size = two}, {.name = "sub", .section = 1}},
            .relocations = {{.section = 0, .instruction = 0, .symbol = 1, .type = R_BPF_64_32_TYPE}},
        };
        REQUIRE_THROWS_WITH(read_test_object(builder.build(), "socket"),
                            Catch::Matchers::ContainsSubstring(
                                "Function entry in section socket falls through into code of no function"));
    }

    SECTION("jumping past the declared end") {
        const TestObjectBuilder builder{
            .sections = {{.name = "socket",
                          .insts = {EbpfInst{.opcode = INST_OP_JA16, .offset = 1}, test_exit, test_mov_r0_0,
                                    test_exit}}},
            .symbols = {{.name = "entry", .section = 0, .size = two}},
        };
        REQUIRE_THROWS_WITH(
            read_test_object(builder.build(), "socket"),
            Catch::Matchers::ContainsSubstring("Function entry in section socket jumps into code of no function"));
    }

    SECTION("code of no function is no program") {
        // What a linker leaves of a definition it dropped: code behind f0 and behind f1 that no symbol covers.
        const TestObjectBuilder builder{
            .sections = {{.name = ".text",
                          .insts = {test_mov_r0_0, test_exit, test_mov_r0_0, test_mov_r0_0, test_mov_r0_0, test_exit,
                                    test_mov_r0_0}}},
            .symbols = {{.name = "f0", .section = 0, .value = 0, .size = two},
                        {.name = "f1", .section = 0, .value = 4 * sizeof(EbpfInst), .size = two}},
        };
        const auto programs = read_test_object(builder.build(), ".text");
        REQUIRE(programs.size() == 2);
        REQUIRE(programs[0].function_name == "f0");
        REQUIRE(programs[0].prog.size() == 2);
        REQUIRE(programs[1].function_name == "f1");
        REQUIRE(programs[1].insn_off == 4 * sizeof(EbpfInst));
        REQUIRE(programs[1].prog.size() == 2);
    }

    SECTION("a symbol without a size ends at the next function") {
        const TestObjectBuilder builder{
            .sections = {{.name = ".text", .insts = {test_mov_r0_0, test_exit, test_mov_r0_0, test_exit}}},
            .symbols = {{.name = "f0", .section = 0, .value = 0, .size = 0},
                        {.name = "f1", .section = 0, .value = two, .size = 0}},
        };
        const auto programs = read_test_object(builder.build(), ".text");
        REQUIRE(programs.size() == 2);
        REQUIRE(programs[0].prog.size() == 2);
        REQUIRE(programs[1].prog.size() == 2);
    }

    SECTION("a size that is not a whole number of instructions") {
        const TestObjectBuilder builder{
            .sections = {{.name = ".text", .insts = {test_mov_r0_0, test_exit}}},
            .symbols = {{.name = "f0", .section = 0, .size = 12}},
        };
        REQUIRE_THROWS_WITH(
            read_test_object(builder.build(), ".text"),
            Catch::Matchers::ContainsSubstring("has a size that is not a whole number of instructions"));
    }
}

// A compiler emits a map load as an lddw with src 0 and a relocation against the map's symbol; the loader writes
// the src and the fd. An lddw that is marked as a map load in the file itself holds an fd, or an index into the
// table of fds, of the process that will load the program. This reader gives the object's maps mock fds 1, 2, ...,
// so reading the stored number as one of those would let the object pick, by position, the map its access is
// checked against. The program is refused, like one with an unresolved relocation, and so is a caller of it.
TEST_CASE("ELF loader rejects a map load that the object stores without a relocation", "[elf][hardening]") {
    constexpr EbpfInst call_sub{.opcode = INST_OP_CALL, .src = INST_CALL_LOCAL, .imm = -1};
    const auto lddw_r1 = [](const uint8_t src) {
        return EbpfInst{.opcode = INST_OP_LDDW_IMM, .dst = 1, .src = src, .imm = 1};
    };
    const std::string message = "loads a map by a literal fd or index at instruction 1";

    for (const uint8_t src :
         {INST_LD_MODE_MAP_FD, INST_LD_MODE_MAP_VALUE, INST_LD_MODE_MAP_BY_IDX, INST_LD_MODE_MAP_VALUE_BY_IDX}) {
        CAPTURE(src);
        // entry holds the load; other, in a section of its own, does not.
        const TestObjectBuilder builder{
            .sections = {{.name = "socket", .insts = {test_mov_r0_0, lddw_r1(src), EbpfInst{}, test_exit}},
                         {.name = "xdp", .insts = {test_mov_r0_0, test_exit}}},
            .symbols = {{.name = "entry", .section = 0}, {.name = "other", .section = 1}},
        };
        const std::string object = builder.build();
        REQUIRE_THROWS_WITH(read_test_object(object, "socket"),
                            Catch::Matchers::ContainsSubstring("Function entry in section socket " + message));
        REQUIRE(read_test_object(object, "xdp").size() == 1);
    }

    SECTION("in a subprogram") {
        const TestObjectBuilder builder{
            .sections = {{.name = "socket", .insts = {call_sub, test_exit}},
                         {.name = ".text",
                          .insts = {test_mov_r0_0, lddw_r1(INST_LD_MODE_MAP_FD), EbpfInst{}, test_exit}}},
            .symbols = {{.name = "entry", .section = 0}, {.name = "sub", .section = 1}},
            .relocations = {{.section = 0, .instruction = 0, .symbol = 1, .type = R_BPF_64_32_TYPE}},
        };
        REQUIRE_THROWS_WITH(read_test_object(builder.build(), "socket"),
                            Catch::Matchers::ContainsSubstring("Function sub in section .text " + message));
    }

    SECTION("the second slot of an lddw is not an instruction") {
        // The upper half of this 64-bit immediate has the bytes of `lddw r1, map_fd`.
        constexpr EbpfInst upper_half{.opcode = INST_OP_LDDW_IMM, .dst = 1, .src = INST_LD_MODE_MAP_FD};
        const TestObjectBuilder builder{
            .sections = {{.name = "socket",
                          .insts = {EbpfInst{.opcode = INST_OP_LDDW_IMM, .dst = 1}, upper_half, test_mov_r0_0,
                                    test_exit}}},
            .symbols = {{.name = "entry", .section = 0}},
        };
        REQUIRE(read_test_object(builder.build(), "socket").size() == 1);
    }

    SECTION("a relocated map load is not affected") {
        LddwRelocationElf elf;
        const auto* maps_sec = elf.add_data_section("maps", small_and_large_legacy_maps());
        elf.add_object("small", 0, 28, maps_sec, ELFIO::STB_GLOBAL);
        const auto large = elf.add_object("large", 28, 28, maps_sec, ELFIO::STB_GLOBAL);
        REQUIRE(relocated_value_size(elf.load({large}), 0, INST_LD_MODE_MAP_FD) == 4096);
    }
}

// A local call without a relocation entry may land on code that no FUNC symbol starts. It then calls into the
// function whose code holds its target, which linking appends to the caller.
TEST_CASE("ELF loader links a local call into the middle of a function", "[elf]") {
    const TestObjectBuilder builder{
        .sections = {{.name = ".text",
                      .insts =
                          {
                              test_call_local(3), test_exit,                       // f0 calls f1 + 2
                              test_mov_r0(1), test_exit, test_mov_r0(2), test_exit // f1
                          }}},
        .symbols = {{.name = "f0", .section = 0, .value = 0},
                    {.name = "f1", .section = 0, .value = 2 * sizeof(EbpfInst)}},
    };
    const auto programs = read_test_object(builder.build(), ".text");
    REQUIRE(programs.size() == 2);
    const std::vector<EbpfInst>& f0 = programs[0].prog;
    REQUIRE(f0.size() == 6);
    REQUIRE(f0[0].opcode == INST_OP_CALL);
    REQUIRE(f0.at(1 + f0[0].imm) == test_mov_r0(2));
}

// Every legacy map symbol has the size of its record, and the records of a section all have one size, which is also
// the stride between them. Symbols that disagree on it leave the record size undetermined: taking the smallest
// would shorten every record of the section and silently drop the fields past it, such as inner_map_idx.
TEST_CASE("ELF loader rejects a legacy maps section whose symbols disagree on the record size", "[elf][hardening]") {
    // Four 28-byte bpf_load_map_def records: two ARRAYs with 4096- and 8-byte values, an ARRAY_OF_MAPS whose
    // inner_map_idx (offset 20) names the second one, and a HASH.
    constexpr uint32_t record_size = 28;
    const std::vector<uint32_t> records = {
        2,  4, 4096, 1, 0, 0, 0, // inner_big
        2,  4, 8,    1, 0, 0, 0, // inner_small
        12, 4, 4,    1, 0, 1, 0, // outer
        1,  4, 4,    1, 0, 0, 0, // unrelated
    };
    const std::vector<std::string> map_names = {"inner_big", "inner_small", "outer", "unrelated"};

    auto build_object = [&](const ELFIO::Elf_Xword unrelated_symbol_size) {
        ELFIO::elfio writer;
        writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
        writer.set_os_abi(ELFIO::ELFOSABI_NONE);
        writer.set_type(ELFIO::ET_REL);
        writer.set_machine(ELFIO::EM_BPF);

        ELFIO::section* text_sec = writer.sections.add("xdp");
        text_sec->set_type(ELFIO::SHT_PROGBITS);
        text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
        text_sec->set_addr_align(8);
        const std::vector insts = {EbpfInst{.opcode = INST_CLS_ALU64 | INST_ALU_OP_MOV | INST_SRC_IMM},
                                   EbpfInst{.opcode = INST_OP_EXIT}};
        text_sec->set_data(reinterpret_cast<const char*>(insts.data()), insts.size() * sizeof(EbpfInst));

        ELFIO::section* maps_sec = writer.sections.add("maps");
        maps_sec->set_type(ELFIO::SHT_PROGBITS);
        maps_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_WRITE);
        maps_sec->set_addr_align(4);
        maps_sec->set_data(reinterpret_cast<const char*>(records.data()), records.size() * sizeof(uint32_t));

        ELFIO::section* str_sec = writer.sections.add(".strtab");
        str_sec->set_type(ELFIO::SHT_STRTAB);
        ELFIO::string_section_accessor str_writer(str_sec);
        ELFIO::section* sym_sec = writer.sections.add(".symtab");
        sym_sec->set_type(ELFIO::SHT_SYMTAB);
        sym_sec->set_addr_align(8);
        sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
        sym_sec->set_link(str_sec->get_index());
        sym_sec->set_info(1);
        ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);
        sym_writer.add_symbol(str_writer, "prog", 0, insts.size() * sizeof(EbpfInst), ELFIO::STB_GLOBAL,
                              ELFIO::STT_FUNC, 0, text_sec->get_index());
        for (size_t i = 0; i < map_names.size(); ++i) {
            const ELFIO::Elf_Xword size = map_names[i] == "unrelated" ? unrelated_symbol_size : record_size;
            sym_writer.add_symbol(str_writer, map_names[i].c_str(), i * record_size, size, ELFIO::STB_GLOBAL,
                                  ELFIO::STT_OBJECT, 0, maps_sec->get_index());
        }

        std::ostringstream out_stream;
        writer.save(out_stream);
        return out_stream.str();
    };

    SECTION("all symbols have the record size") {
        std::istringstream in_stream(build_object(record_size));
        const auto programs = read_elf(in_stream, "memory", "xdp", "", VerifierOptions{}, &g_ebpf_platform_linux);
        REQUIRE(programs.size() == 1);
        const auto& descriptors = *programs[0].info.map_descriptors;
        REQUIRE(descriptors.size() == map_names.size());
        // outer's inner map is inner_small, as its record says.
        REQUIRE(descriptors[2].inner_map_fd == descriptors[1].original_fd);
    }

    SECTION("one symbol is smaller than its record") {
        std::istringstream in_stream(build_object(16));
        REQUIRE_THROWS_WITH(read_elf(in_stream, "memory", "xdp", "", VerifierOptions{}, &g_ebpf_platform_linux),
                            Catch::Matchers::ContainsSubstring("map symbols disagree on the record size"));
    }

    SECTION("one symbol is larger than its record") {
        std::istringstream in_stream(build_object(56));
        REQUIRE_THROWS_WITH(read_elf(in_stream, "memory", "xdp", "", VerifierOptions{}, &g_ebpf_platform_linux),
                            Catch::Matchers::ContainsSubstring("map symbols disagree on the record size"));
    }
}

// The loader that resolves the address of a function (libbpf, for the callback a program passes to a helper) writes
// a function's address into the lddw that loads it. The immediate the file holds there, usually 0, is a placeholder:
// analyzed as that number, a test of the address against null prunes the code that runs, and the address can leave
// the program as a number. The lddw is marked as loading a function pointer instead. Its target is not resolved:
// the body of a callback is not analyzed, so a helper must not accept it.
TEST_CASE("ELF loader loads the address of code as a function pointer", "[elf][hardening]") {
    constexpr EbpfInst lddw_r1{.opcode = INST_OP_LDDW_IMM, .dst = 1};
    constexpr EbpfInst mov_r6_r1{.opcode = INST_CLS_ALU64 | INST_ALU_OP_MOV | INST_SRC_REG, .dst = 6, .src = 1};
    // The unnamed symbol stands for the section symbol of .text, against which clang relocates `&static_function`.
    const auto object = [&](const std::vector<EbpfInst>& insts, const std::string& section) {
        return TestObjectBuilder{
            .sections = {{.name = section, .insts = insts}, {.name = ".text", .insts = {test_mov_r0_0, test_exit}}},
            .symbols = {{.name = "prog", .section = 0}, {.name = "", .section = 1}},
            .relocations = {{.section = 0, .instruction = 1, .symbol = 1, .type = R_BPF_64_64_TYPE}},
        }
            .build();
    };
    const VerifierOptions options{};
    const auto verifies = [&](const RawProgram& program) {
        const auto sequence = unmarshal(program, options);
        REQUIRE(std::holds_alternative<InstructionSeq>(sequence));
        const ThreadLocalGuard guard;
        return verify(Program::from_sequence(std::get<InstructionSeq>(sequence), program.info, options), options);
    };

    SECTION("code guarded by a test of the address is verified") {
        // r6 = r1; r1 = &function ll; if r1 == 0 goto +3; r0 = *(u64 *)(r6 + 4096); *(u64 *)(r10 + 8) = r0; exit;
        // r0 = 0; exit. The guarded block reads past the context and writes above the stack frame.
        const auto programs = read_test_object(
            object({mov_r6_r1, lddw_r1, EbpfInst{},
                    EbpfInst{.opcode = INST_CLS_JMP | (0x1 << 4), .dst = 1, .offset = 3}, // if r1 == 0
                    EbpfInst{.opcode = INST_CLS_LDX | INST_MODE_MEM | INST_SIZE_DW, .dst = 0, .src = 6, .offset = 4096},
                    EbpfInst{.opcode = INST_CLS_STX | INST_MODE_MEM | INST_SIZE_DW, .dst = 10, .src = 0, .offset = 8},
                    test_exit, test_mov_r0_0, test_exit},
                   "xdp"),
            "xdp");
        REQUIRE(programs.size() == 1);
        REQUIRE(programs[0].info.func_address_offsets == std::set<size_t>{1});
        const auto sequence = unmarshal(programs[0], options);
        REQUIRE(std::holds_alternative<InstructionSeq>(sequence));
        const auto& [label, load, _] = std::get<InstructionSeq>(sequence).at(1);
        REQUIRE(load == Instruction{LoadPseudo{.dst = Reg{1}, .addr = {.kind = PseudoAddress::Kind::FUNC_ADDR}}});
        REQUIRE_FALSE(verifies(programs[0]));
    }

    SECTION("the address cannot be returned as a number") {
        // r6 = r1; r1 = &function ll; r0 = r1; exit.
        const auto programs = read_test_object(
            object({mov_r6_r1, lddw_r1, EbpfInst{},
                    EbpfInst{.opcode = INST_CLS_ALU64 | INST_ALU_OP_MOV | INST_SRC_REG, .dst = 0, .src = 1}, test_exit},
                   "socket"),
            "socket");
        REQUIRE(programs.size() == 1);
        REQUIRE_FALSE(verifies(programs[0]));
    }

    SECTION("taking the address without using it is accepted") {
        const auto programs =
            read_test_object(object({mov_r6_r1, lddw_r1, EbpfInst{}, test_mov_r0_0, test_exit}, "xdp"), "xdp");
        REQUIRE(programs.size() == 1);
        REQUIRE(verifies(programs[0]));
    }

    SECTION("a relocation against code on another instruction stays unresolved") {
        REQUIRE_THROWS_WITH(read_test_object(object({mov_r6_r1, test_mov_r0_0, test_exit}, "xdp"), "xdp"),
                            Catch::Matchers::ContainsSubstring("Unresolved symbols found"));
    }
}

// A zero-byte SHT_PROGBITS section yields a non-null buffer pointer with size 0 when loaded by ELFIO.
// vector_of<T>() constructs an empty std::vector<T> whose data() may be nullptr, so copying with
// std::memcpy(v.data(), data, 0) without a non-empty guard invokes ISO C/C++ undefined behavior.
TEST_CASE("ELF loader rejects zero-byte .BTF sections cleanly", "[elf][hardening]") {
    auto build_empty_btf_object = [](const bool with_maps) {
        ELFIO::elfio writer;
        writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
        writer.set_os_abi(ELFIO::ELFOSABI_NONE);
        writer.set_type(ELFIO::ET_REL);
        writer.set_machine(ELFIO::EM_BPF);

        ELFIO::section* text_sec = writer.sections.add("xdp");
        text_sec->set_type(ELFIO::SHT_PROGBITS);
        text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
        text_sec->set_addr_align(8);
        const std::vector<EbpfInst> insts = {test_mov_r0_0, test_exit};
        text_sec->set_data(reinterpret_cast<const char*>(insts.data()), insts.size() * sizeof(EbpfInst));

        if (with_maps) {
            ELFIO::section* maps_sec = writer.sections.add(".maps");
            maps_sec->set_type(ELFIO::SHT_PROGBITS);
            maps_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_WRITE);
            maps_sec->set_addr_align(4);
            maps_sec->set_data(std::string(16, '\0'));
        }

        ELFIO::section* btf_sec = writer.sections.add(".BTF");
        btf_sec->set_type(ELFIO::SHT_PROGBITS);
        btf_sec->set_addr_align(4);
        btf_sec->set_size(0);

        ELFIO::section* str_sec = writer.sections.add(".strtab");
        str_sec->set_type(ELFIO::SHT_STRTAB);
        ELFIO::string_section_accessor str_writer(str_sec);

        ELFIO::section* sym_sec = writer.sections.add(".symtab");
        sym_sec->set_type(ELFIO::SHT_SYMTAB);
        sym_sec->set_addr_align(8);
        sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
        sym_sec->set_link(str_sec->get_index());
        sym_sec->set_info(1);
        ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);
        sym_writer.add_symbol(str_writer, "prog", 0, insts.size() * sizeof(EbpfInst), ELFIO::STB_GLOBAL,
                              ELFIO::STT_FUNC, 0, text_sec->get_index());

        std::ostringstream out_stream;
        writer.save(out_stream);
        return out_stream.str();
    };

    auto assert_empty_btf_section = [](const std::string& object) {
        std::istringstream check_stream(object);
        ELFIO::elfio reader;
        REQUIRE(reader.load(check_stream));
        const ELFIO::section* btf_sec = reader.sections[".BTF"];
        REQUIRE(btf_sec != nullptr);
        REQUIRE(btf_sec->get_data() != nullptr);
        REQUIRE(btf_sec->get_size() == 0);
    };

    SECTION("standalone zero-byte .BTF section") {
        const std::string object = build_empty_btf_object(/*with_maps=*/false);
        assert_empty_btf_section(object);
        std::istringstream in_stream(object);
        REQUIRE_THROWS_AS(read_elf(in_stream, "memory", "xdp", "", VerifierOptions{}, &g_ebpf_platform_linux),
                          UnmarshalError);
        std::istringstream msg_stream(object);
        REQUIRE_THROWS_WITH(read_elf(msg_stream, "memory", "xdp", "", VerifierOptions{}, &g_ebpf_platform_linux),
                            Catch::Matchers::ContainsSubstring("Unsupported or invalid BTF data"));
    }

    SECTION("zero-byte .BTF section paired with .maps") {
        const std::string object = build_empty_btf_object(/*with_maps=*/true);
        assert_empty_btf_section(object);
        std::istringstream in_stream(object);
        REQUIRE_THROWS_AS(read_elf(in_stream, "memory", "xdp", "", VerifierOptions{}, &g_ebpf_platform_linux),
                          UnmarshalError);
        std::istringstream msg_stream(object);
        REQUIRE_THROWS_WITH(read_elf(msg_stream, "memory", "xdp", "", VerifierOptions{}, &g_ebpf_platform_linux),
                            Catch::Matchers::ContainsSubstring("Unsupported or invalid BTF data"));
    }

    SECTION("vector_of handles zero-length spans without calling memcpy on nullptr") {
        const char byte = 0;
        REQUIRE(vector_of<std::byte>(&byte, 0).empty());
        REQUIRE(vector_of<EbpfInst>(&byte, 0).empty());
        REQUIRE_THROWS_AS(vector_of<std::byte>(nullptr, 0), UnmarshalError);
    }
}

// Regression test: libbtf::read_btf() reads 4-byte-aligned BTF and BTF.ext records via reinterpret_cast.
// Rejecting misaligned header or subsection offsets in validate_sections_found_by_name() prevents undefined
// behavior (UBSan misaligned-address loads) when loading malformed .BTF or .BTF.ext sections.
TEST_CASE("ELF loader rejects misaligned BTF and BTF.ext header or subsection offsets", "[elf][btf][hardening]") {
    auto append_u16 = [](std::string& data, const uint16_t value, const bool little_endian = true) {
        const uint16_t encoded =
            little_endian ? boost::endian::native_to_little(value) : boost::endian::native_to_big(value);
        data.append(reinterpret_cast<const char*>(&encoded), sizeof(encoded));
    };
    auto append_u32 = [](std::string& data, const uint32_t value, const bool little_endian = true) {
        const uint32_t encoded =
            little_endian ? boost::endian::native_to_little(value) : boost::endian::native_to_big(value);
        data.append(reinterpret_cast<const char*>(&encoded), sizeof(encoded));
    };
    auto append_inst = [](std::string& data, const uint8_t opcode, const uint8_t dst, const int32_t imm) {
        const uint8_t bytes[8] = {
            opcode,
            dst,
            0,
            0,
            static_cast<uint8_t>(imm & 0xFF),
            static_cast<uint8_t>((imm >> 8) & 0xFF),
            static_cast<uint8_t>((imm >> 16) & 0xFF),
            static_cast<uint8_t>((imm >> 24) & 0xFF),
        };
        data.append(reinterpret_cast<const char*>(bytes), sizeof(bytes));
    };

    const auto build_elf = [&](const std::string& btf_data, const std::optional<std::string>& btf_ext_data) {
        ELFIO::elfio writer;
        writer.create(ELFIO::ELFCLASS64, ELFIO::ELFDATA2LSB);
        writer.set_os_abi(ELFIO::ELFOSABI_NONE);
        writer.set_type(ELFIO::ET_REL);
        writer.set_machine(ELFIO::EM_BPF);

        ELFIO::section* text_sec = writer.sections.add("xdp");
        text_sec->set_type(ELFIO::SHT_PROGBITS);
        text_sec->set_flags(ELFIO::SHF_ALLOC | ELFIO::SHF_EXECINSTR);
        text_sec->set_addr_align(8);
        std::string inst_data;
        append_inst(inst_data, INST_CLS_ALU64 | INST_ALU_OP_MOV | INST_SRC_IMM, 0, 2);
        append_inst(inst_data, INST_OP_EXIT, 0, 0);
        text_sec->set_data(inst_data);

        ELFIO::section* btf_sec = writer.sections.add(".BTF");
        btf_sec->set_type(ELFIO::SHT_PROGBITS);
        btf_sec->set_addr_align(4);
        btf_sec->set_data(btf_data);

        if (btf_ext_data) {
            ELFIO::section* btf_ext_sec = writer.sections.add(".BTF.ext");
            btf_ext_sec->set_type(ELFIO::SHT_PROGBITS);
            btf_ext_sec->set_addr_align(4);
            btf_ext_sec->set_data(*btf_ext_data);
        }

        ELFIO::section* str_sec = writer.sections.add(".strtab");
        str_sec->set_type(ELFIO::SHT_STRTAB);
        ELFIO::string_section_accessor str_writer(str_sec);

        ELFIO::section* sym_sec = writer.sections.add(".symtab");
        sym_sec->set_type(ELFIO::SHT_SYMTAB);
        sym_sec->set_addr_align(8);
        sym_sec->set_entry_size(writer.get_default_entry_size(ELFIO::SHT_SYMTAB));
        sym_sec->set_link(str_sec->get_index());
        sym_sec->set_info(1);
        ELFIO::symbol_section_accessor sym_writer(writer, sym_sec);
        sym_writer.add_symbol(str_writer, "prog", 0, inst_data.size(), ELFIO::STB_GLOBAL, ELFIO::STT_FUNC, 0,
                              text_sec->get_index());

        std::ostringstream out_stream;
        writer.save(out_stream);
        return out_stream.str();
    };

    const auto require_misaligned_btf_error = [](const std::string& elf_bytes, const VerifierOptions& options,
                                                 const std::string& expected_section) {
        const std::string expected = "Section " + expected_section + " of ELF file memory has misaligned 4-byte BTF";
        std::istringstream type_stream(elf_bytes);
        REQUIRE_THROWS_AS(read_elf(type_stream, "memory", "xdp", "", options, &g_ebpf_platform_linux), UnmarshalError);
        std::istringstream msg_stream(elf_bytes);
        REQUIRE_THROWS_WITH(read_elf(msg_stream, "memory", "xdp", "", options, &g_ebpf_platform_linux),
                            Catch::Matchers::ContainsSubstring(expected));
    };

    SECTION(".BTF type_off alignment in both BTF byte orders") {
        const bool btf_little_endian = GENERATE(true, false);
        CAPTURE(btf_little_endian);

        const auto build_btf = [&](const uint32_t type_off) {
            std::string btf_types;
            append_u32(btf_types, 1, btf_little_endian);        // name_off -> "int"
            append_u32(btf_types, 1U << 24, btf_little_endian); // BTF_KIND_INT, vlen 0
            append_u32(btf_types, 4, btf_little_endian);        // size = 4
            append_u32(btf_types, 32, btf_little_endian);       // 32 bits, unsigned
            const std::string btf_strings{"\0int\0\0", 6};

            std::string btf_data;
            append_u16(btf_data, 0xeb9fU, btf_little_endian);                                            // magic
            btf_data.push_back('\x01');                                                                  // version
            btf_data.push_back('\x00');                                                                  // flags
            append_u32(btf_data, 24, btf_little_endian);                                                 // hdr_len
            append_u32(btf_data, type_off, btf_little_endian);                                           // type_off
            append_u32(btf_data, gsl::narrow<uint32_t>(btf_types.size()), btf_little_endian);            // type_len
            append_u32(btf_data, type_off + gsl::narrow<uint32_t>(btf_types.size()), btf_little_endian); // str_off
            append_u32(btf_data, gsl::narrow<uint32_t>(btf_strings.size()), btf_little_endian);          // str_len
            btf_data.append(type_off, '\0');
            btf_data += btf_types;
            btf_data += btf_strings;
            return btf_data;
        };

        SECTION("aligned control loads cleanly") {
            const std::string elf_bytes = build_elf(build_btf(0), std::nullopt);
            std::istringstream in_stream(elf_bytes);
            const auto programs = read_elf(in_stream, "memory", "xdp", "", VerifierOptions{}, &g_ebpf_platform_linux);
            REQUIRE(programs.size() == 1);
        }

        SECTION("misaligned type_off is rejected") {
            require_misaligned_btf_error(build_elf(build_btf(1), std::nullopt), VerifierOptions{}, ".BTF");
        }
    }

    SECTION(".BTF with misaligned hdr_len") {
        std::string btf_types;
        append_u32(btf_types, 1);        // name_off -> "int"
        append_u32(btf_types, 1U << 24); // BTF_KIND_INT, vlen 0
        append_u32(btf_types, 4);        // size = 4
        append_u32(btf_types, 32);       // 32 bits, unsigned
        const std::string btf_strings{"\0int\0\0", 6};

        std::string btf_data{"\x9f\xeb\x01\x00", 4};
        append_u32(btf_data, 25);                                        // misaligned hdr_len
        append_u32(btf_data, 0);                                         // type_off
        append_u32(btf_data, gsl::narrow<uint32_t>(btf_types.size()));   // type_len = 16
        append_u32(btf_data, gsl::narrow<uint32_t>(btf_types.size()));   // str_off = 16
        append_u32(btf_data, gsl::narrow<uint32_t>(btf_strings.size())); // str_len = 6
        btf_data.push_back('\0');
        btf_data += btf_types;
        btf_data += btf_strings;

        require_misaligned_btf_error(build_elf(btf_data, std::nullopt), VerifierOptions{}, ".BTF");
    }

    SECTION(".BTF.ext with misaligned line_info_off") {
        // Pair a valid .BTF section with the malformed .BTF.ext section so read_elf() reaches
        // .BTF.ext line-info parsing when print_line_info is enabled.
        const std::string btf_strings{"\0xdp\0file\0src\0\0\0", 16};
        std::string btf_data{"\x9f\xeb\x01\x00", 4};
        append_u32(btf_data, 24);                                        // hdr_len
        append_u32(btf_data, 0);                                         // type_off
        append_u32(btf_data, 0);                                         // type_len
        append_u32(btf_data, 0);                                         // str_off
        append_u32(btf_data, gsl::narrow<uint32_t>(btf_strings.size())); // str_len = 16
        btf_data += btf_strings;

        std::string line_info;
        append_u32(line_info, 16);       // line_info_rec_size = sizeof(bpf_line_info_t)
        append_u32(line_info, 1);        // sec_name_off -> "xdp"
        append_u32(line_info, 1);        // num_info
        append_u32(line_info, 0);        // insn_off
        append_u32(line_info, 5);        // file_name_off -> "file"
        append_u32(line_info, 10);       // line_off -> "src"
        append_u32(line_info, 1U << 10); // line 1, col 0

        std::string btf_ext_data{"\x9f\xeb\x01\x00", 4};
        append_u32(btf_ext_data, 24);                                      // hdr_len
        append_u32(btf_ext_data, 0);                                       // func_info_off
        append_u32(btf_ext_data, 0);                                       // func_info_len
        append_u32(btf_ext_data, 1);                                       // misaligned line_info_off
        append_u32(btf_ext_data, gsl::narrow<uint32_t>(line_info.size())); // line_info_len = 28
        btf_ext_data.push_back('\0');
        btf_ext_data += line_info;

        VerifierOptions options{};
        options.verbosity_opts.print_line_info = true;
        require_misaligned_btf_error(build_elf(btf_data, btf_ext_data), options, ".BTF.ext");
    }
}
