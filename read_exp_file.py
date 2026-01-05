import dataclasses
import io
import lzma
import struct
import typing
from collections import namedtuple


def read_string(input_file: typing.BinaryIO):
    length = read_short_big_endian(input_file)
    out_string = b''
    i = 0
    while i < length:
        next_i = i + 1
        char ,= input_file.read(1)
        if (char & 0xff) < 0xe0:
            if (char & 0xff) < 0xc0:
                out_string += char.to_bytes(1)
            else:
                next_char ,= input_file.read(1)
                out_string += (((char << 6)&0xff) | (next_char & 0x3f)).to_bytes(1)
                next_i = i + 2
        else:
            nc1, nc2 = input_file.read(2)
            out_string += (((nc1 << 6) & 0xff)|(nc2&0x3f)).to_bytes(1)
            next_i = i + 3
        i = next_i
    return out_string.decode('utf-8')

class CSKiwiEngine:
    mem_address_upper: list[int]
    value_buffer: list[int]
    opcode_buffer: bytearray
    value_count: int
    pc: int
    upper_limit: int
    upper_limit2: int
    syscallId: int
    request_syscall: int

    syscall_indexer: int #0x32
    syscallParameter: int #0x36
    field_0x38: int

    def __init__(self, value_buffer: list[int], opcode_buffer: bytearray,
                 value_count: int,
                 upper_limit: int, upper_limit2: int, short_count: int):
        self.mem_address_upper = value_buffer
        self.value_buffer = [0] * short_count
        self.short_count = short_count
        self.opcode_buffer = opcode_buffer
        self.value_count = value_count
        self.pc = 0
        self.upper_limit = upper_limit
        self.upper_limit2 = upper_limit2
        self.syscall_indexer = 0
        self.lower_limit = 0x7ff5 - short_count

    def execute(self, steps_to_execute: int):
        steps_to_execute = (
            steps_to_execute if steps_to_execute >= 0
            else 2_000_000_000
        )
        for i in range(steps_to_execute):
            pc = self.pc
            if pc < self.upper_limit2:
                opcode = self.opcode_buffer[pc]
                pc = pc << 1
                buffer = self.opcode_buffer
            else:
                opcode = self.opcode_buffer[pc - self.upper_limit2]
                pc = (pc - self.upper_limit2) << 1
                buffer = self.opcode_buffer
            arg = short_le_from_bytes(buffer[pc:pc+2])
            self.request_syscall = 2
            if 0 < self.syscall_indexer:
                syscall_indexer_ptr_in_mem = self.syscall_indexer - 1
            else:
                syscall_indexer_ptr_in_mem = self.syscall_indexer
            print(self.syscall_indexer)
            syscall_indexer_in_mem = self.value_buffer[syscall_indexer_ptr_in_mem]
            match (opcode-1):
                case 2:
                    arg = self.value_buffer[self.syscall_indexer - 1]
                    self.syscall_indexer = self.syscall_indexer - 1
                    self.field_0x38 = arg
                case 0x19:
                    self.value_buffer[syscall_indexer_ptr_in_mem] = arg
                    self.syscall_indexer += 1
                case 0x1e:
                    self.syscallParameter = arg & 0xff
                    arg = arg >> 8
                    self.syscallId = arg
                    self.request_syscall = 1
                    self.pc = self.pc + 1
                    return 0
                case 0x2c:
                    if syscall_indexer_in_mem == 0:
                        self.pc = self.pc + arg - 1
                case x:
                    print('unimplemented opcode:',hex(x))
            self.pc += 1
        return 1



class SHSScript(CSKiwiEngine):
    is_loading: bool
    is_waiting_for_ui_or_syscall: bool
    field_0x85: int

    def __init__(self, value_buffer: list[int], opcode_buffer: bytearray,
                 value_count: int, upper_limit: int, upper_limit2: int):
        super().__init__(value_buffer, opcode_buffer, value_count, upper_limit, upper_limit2, 0x400)
        self.is_loading = False
        self.is_waiting_for_ui_or_syscall = False
        self.field_0x85 = 0
        self.request_syscall = 0
        self.syscallParameter = 0xffff

    def executeWithSyscalls(self):
        while (not self.is_waiting_for_ui_or_syscall) and (self.field_0x85 == 0) and (self.is_loading == False):
            while self.request_syscall != 1:
                if self.execute(-1) != 0:
                    return True
            self.syscall(self.syscallId)

    def syscall(self, syscall_id, *args):
        retval = 0x80000000
        if syscall_id == 0x5a:
            index = (self.syscall_indexer + 1) - self.syscallParameter
            if self.value_buffer[
                index
            ] != -1:
                stack_string = self.get_string_from_stack_with_name_replacement(2)
                print('[SCHEDULE_CAPTION]',stack_string)
        else:
            raise NotImplementedError(
                f'Unimplemented syscall: {hex(syscall_id)}'
            )
        if self.is_waiting_for_ui_or_syscall == False or retval != 0x80000000:
            self.syscallParameter = retval
            self.syscall_indexer = self.syscall_indexer - self.syscallParameter
            self.is_waiting_for_ui_or_syscall = False
            self.field_0x85 = 0
            self.request_syscall = 2
        return retval

    def get_string_from_stack_with_name_replacement(self, index):
        stack_string = self.get_string_from_stack(index)
        return stack_string

    def get_string_from_stack(self, index):
        idx = (index + self.syscall_indexer - 1) - self.syscallParameter
        rmem_indexer = self.value_buffer[idx]
        print('attempting to index:', rmem_indexer)
        if 0x7ff4 < rmem_indexer:
            raise ValueError('unimplemented memory access')
        return self.read_buffer_string(rmem_indexer)

    def deref_pointer(self, index):
        sub_ptr = index
        if sub_ptr < self.lower_limit:
            if sub_ptr < self.upper_limit:
                sub_ptr <<= 1
                address_ptr = self.value_buffer
            else:
                sub_ptr = (sub_ptr - self.upper_limit)
                address_ptr = self.mem_address_upper
        else:
            sub_ptr = (sub_ptr - self.lower_limit)
            address_ptr = self.value_buffer
        return address_ptr[sub_ptr]

    def get_string_length(self, index):
        i = 0
        while True:
            val = self.deref_pointer(index)
            if val < 0x100:
                return i
            if (val & 0xff) == 0: break
            index += 1
            i += 2
        return i + 1

    def read_buffer_string(self, index):
        if index == 0xffffffff:
            return ""
        # strlen = self.get_string_length(index)
        out_string = ""
        while True:
            two_char = self.deref_pointer(index)
            if two_char & 0xff00 == 0: break
            out_string += chr((two_char & 0xff00) >> 8)
            if two_char & 0xff == 0: break
            out_string += chr(two_char & 0xff)
            index += 1
        return out_string


def load_script(script: bytes):
    """

    reference: CSKiwiEngine::loadScript
    :param script: content of script to load
    :return:
    """
    byteio = io.BytesIO(script)
    _ = read_int_big_endian(byteio) # skipped int
    somevalue = byteio.read(1)[0]
    upper_limit = 0
    upper_limit2 = 0
    if somevalue > 1:
        if byteio.read(1)[0] != 0:
            upper_limit = read_short_big_endian(byteio)
            upper_limit2 = read_short_big_endian(byteio)
    byteio.read(1) # skipped boolean
    value_count_1 = read_short_big_endian(byteio)
    value_count_2 = read_short_big_endian(byteio)
    value_count_3 = read_short_big_endian(byteio)
    opcode_buffer_size = read_short_big_endian(byteio)
    value_count = value_count_1 + value_count_2 + value_count_3
    value_buffer = []
    if value_count_1 > 0:
        for i in range(value_count_1):
            value = read_short_big_endian(byteio)
            value_buffer.append(value)
    value_index = value_count_2 + value_count_1

    if value_index < value_index + value_count_3:
        for i in range(value_count_3):
            value_buffer.append(read_short_big_endian(byteio))
    i_char = 0
    i_short = 0
    opcode_buffer = bytearray(opcode_buffer_size << 1)
    while True:
        byte ,= byteio.read(1)
        opcode_buffer[i_char] = byte & 0xff
        if byte < 0x5c:
            if byte < 0x19:
                if (byte & 0xffff) == 1:
                    write_short(opcode_buffer, byteio, i_char+1)
                    i_char += 2
            elif byte > 0x3f:
                if (byte - 0x40 & 0xffff) <= 1:
                    write_short(opcode_buffer, byteio, i_char+1)
                    i_char += 2
            elif (
                    ((byte - 0x19 & 0xffff) < 0x16) and
                    ((1 << (byte - 0x19 & 0xff) & 0x3f84e7) != 0)
            ):
                write_short(opcode_buffer, byteio, i_char+1)
                i_char += 2
        elif byte != 0x5c:
            pass
        else:
            write_short(opcode_buffer, byteio, i_char+1)
            i_char += 2
        i_char += 1
        if i_char >= (opcode_buffer_size << 1): break
    return SHSScript(value_buffer, opcode_buffer, value_count, upper_limit, upper_limit2)


def write_short(out_buffer, byte_io, index):
    bytes_2 = byte_io.read(2)
    out_buffer[index:index+2] = bytes_2


@dataclasses.dataclass
class ResourceManager:
    elements: dict[int, bytes]

    def load_main_script(self):
        return load_script(self.elements[25001])

def read_exp_file(input_file: typing.BinaryIO):
    input_file.seek(5, 0)
    element_count = read_int_big_endian(input_file)
    input_file.seek(9, 0)
    byte_input = input_file.read(element_count * 6)
    byte_array = bytearray(element_count << 3)
    byte_count = 0
    elements = {}
    for i in range(element_count):
        short = byte_input[:2]
        byte_array[byte_count:byte_count+2] = short

        long = byte_input[2:6]
        byte_array[byte_count+4:byte_count+8] = long

        byte_count += 8

        byte_input = byte_input[6:]

        tag_value ,= struct.unpack('>H', short)
        ptr_value ,= struct.unpack('>I', long)

        input_file.seek(ptr_value, 0)
        bytelen, unknown_1, attr = struct.unpack('>3I', input_file.read(0xc))

        element_bytes = input_file.read(bytelen)
        if (attr & 1) != 0:
            element_bytes = lzma_decode(element_bytes)
            if tag_value == 25001:
                print()
            with open(f'{tag_value}.dec', 'wb') as f:
                f.write(element_bytes)

        elements[tag_value] = element_bytes
    return ResourceManager(elements)


def lzma_decode(lzma_bytes):
    input_len = lzma_bytes[0]
    lzma_bytes = lzma_bytes[13:]
    while input_len > 0x2c:
        input_len -= 0x2d
    length2 = 0
    if input_len >= 9:
        while input_len >= 8:
            length2 += 1
            input_len -= 9
    length = input_len
    length_1 = (0x300 << (length + length2&0xff)) * 2 + 0xe6c
    decompressor = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
        {'id': lzma.FILTER_LZMA1}
    ])
    return decompressor.decompress(lzma_bytes)


@dataclasses.dataclass
class SHSEpisode:
    season: int
    episode: int
    title_en: str
    title_fr: str
    title_it: str
    title_de: str
    title_es: str
    header_title_en: str
    header_title_fr: str
    header_title_it: str
    header_title_de: str
    header_title_es: str
    filename: str
    sell_id: int

    def load_episode(self):
        with open(self.filename, 'rb') as f:
            return read_exp_file(f)


def read_episode_meta(input_file: typing.BinaryIO) -> SHSEpisode | None:
    has_episode = input_file.read(1)[0]
    if has_episode == 0: return None
    season = read_short_big_endian(input_file)
    episode = read_short_big_endian(input_file)
    title_en = read_string(input_file)
    title_fr = read_string(input_file)
    title_it = read_string(input_file)
    title_de = read_string(input_file)
    title_es = read_string(input_file)

    header_title_en = read_string(input_file)
    header_title_fr = read_string(input_file)
    header_title_it = read_string(input_file)
    header_title_de = read_string(input_file)
    header_title_es = read_string(input_file)

    filename = read_string(input_file)

    sell_id = read_int_big_endian(input_file)

    return SHSEpisode(
        season, episode,
        title_en, title_fr, title_it, title_de, title_es,
        header_title_en, header_title_fr, header_title_it,
        header_title_de, header_title_es,
        filename, sell_id
    )


def read_short_big_endian(input_file) -> int:
    bytes_short = input_file.read(2)
    return short_be_from_bytes(bytes_short)


def short_be_from_bytes(bytes_short) -> int:
    return struct.unpack('>H', bytes_short)[0]


def read_short_little_endian(input_file) -> int:
    bytes_short = input_file.read(2)
    return short_le_from_bytes(bytes_short)


def short_le_from_bytes(bytes_short) -> int:
    return struct.unpack('<H', bytes_short)[0]


@dataclasses.dataclass
class SHSOptions:
    episode_in_progress: SHSEpisode | None
    episodes: list[SHSEpisode]
    variables: dict[str, str]

def read_options_file(input_file: typing.BinaryIO):
    header = input_file.read(0xc)
    if header != b'SHS_OPTIONS\x00':
        raise ValueError("Invalid file: Header does not start with b'SHS_OPTIONS':", header)
    hdr_magic = read_int_big_endian(input_file)
    if hdr_magic != 0x11:
        raise ValueError('Invalid file header: 0x11 expected after Magic:',hex(hdr_magic))
    input_file.read(4) # skipped int?

    new_episode_available = input_file.read(2)
    ch_2 = input_file.read(2)

    vibration_enabled = bool(input_file.read(1)[0])

    fx_volume = read_int_big_endian(input_file)
    music_volume = read_int_big_endian(input_file)

    current_played_episode = read_episode_meta(input_file)

    episode_count = read_int_big_endian(input_file)

    episodes = []
    for i in range(episode_count):
        episode = read_episode_meta(input_file)
        episodes.append(episode)

    rename_count = read_short_big_endian(input_file)
    variables = {}

    for i in range(rename_count):
        variable_name = read_string(input_file)
        variable_value = read_string(input_file)
        variables[variable_name] = variable_value

    return SHSOptions(
        current_played_episode,
        episodes,
        variables
    )

def read_int_big_endian(input_file) -> int:
    return struct.unpack('>I', input_file.read(4))[0]

def main():
    # with open('cod_options.sav', 'rb') as f:
    #     opt_file = read_options_file(f)
    #     episode = opt_file.episode_in_progress.load_episode()
    with open('15_5_Hanging_by_a_Thread.exp', 'rb') as f:
        episode = read_exp_file(f)
    episode.load_main_script().executeWithSyscalls()
main()