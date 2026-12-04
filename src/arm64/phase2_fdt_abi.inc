// Private bounded FDT parse workspace. Blob bases are 8-byte aligned; all spans are offsets into the read-only blob.
// The validator rejects wrapping blob/workspace ranges, multiple roots, and parent properties after a child.
.equ K18_FDT_MAGIC,                  0x57445446 // bytes "FDTW" on little-endian AArch64
.equ K18_FDT_ABI_VERSION,            1
.equ K18_FDT_MAX_BYTES,               262144
.equ K18_FDT_MAX_DEPTH,               32
.equ K18_FDT_MAX_NODES,               512
.equ K18_FDT_MAX_PROPERTIES,          4096
.equ K18_FDT_MAX_TOKENS,              8192
.equ K18_FDT_MAX_RESERVATIONS,        16384

.equ K18_FDT_WS_MAGIC,               0
.equ K18_FDT_WS_VERSION,             4
.equ K18_FDT_WS_NODE_COUNT,           8
.equ K18_FDT_WS_PROPERTY_COUNT,       12
.equ K18_FDT_WS_RESERVATION_COUNT,    16
.equ K18_FDT_WS_TOKEN_COUNT,          20
.equ K18_FDT_WS_MAX_DEPTH,            24
.equ K18_FDT_WS_NODES_OFFSET,         28
.equ K18_FDT_WS_PROPERTIES_OFFSET,    32
.equ K18_FDT_WS_RESERVATIONS_OFFSET,  36
.equ K18_FDT_WS_BYTES,                40
.equ K18_FDT_WS_HEADER_BYTES,         64

.equ K18_FDT_NODE_BYTES,              32
.equ K18_FDT_NODE_PARENT,             0
.equ K18_FDT_NODE_DEPTH,              4
.equ K18_FDT_NODE_NAME_OFFSET,        8
.equ K18_FDT_NODE_NAME_LENGTH,        12
.equ K18_FDT_NODE_FIRST_PROPERTY,     16
.equ K18_FDT_NODE_PROPERTY_COUNT,     20
// Set when a child has been parsed; FDT requires a node's properties before its children.
.equ K18_FDT_NODE_HAS_CHILD,          24

.equ K18_FDT_PROPERTY_BYTES,          24
.equ K18_FDT_PROPERTY_NODE,           0
.equ K18_FDT_PROPERTY_NAME_OFFSET,    4
.equ K18_FDT_PROPERTY_VALUE_OFFSET,   8
.equ K18_FDT_PROPERTY_LENGTH,         12
.equ K18_FDT_PROPERTY_NAME_LENGTH,    16

.equ K18_FDT_RESERVATION_BYTES,       16
.equ K18_FDT_RESERVATION_ADDRESS,     0
.equ K18_FDT_RESERVATION_LENGTH,      8
.equ K18_FDT_NIL_NODE,                0xFFFFFFFF

.equ K18_FDT_WS_NODES_OFFSET_VALUE,   K18_FDT_WS_HEADER_BYTES
.equ K18_FDT_WS_PROPERTIES_OFFSET_VALUE, (K18_FDT_WS_HEADER_BYTES + K18_FDT_MAX_NODES * K18_FDT_NODE_BYTES)
.equ K18_FDT_WS_RESERVATIONS_OFFSET_VALUE, (K18_FDT_WS_PROPERTIES_OFFSET_VALUE + K18_FDT_MAX_PROPERTIES * K18_FDT_PROPERTY_BYTES)
.equ K18_FDT_WORKSPACE_BYTES, (K18_FDT_WS_RESERVATIONS_OFFSET_VALUE + K18_FDT_MAX_RESERVATIONS * K18_FDT_RESERVATION_BYTES)
.equ K18_FDT_WORKSPACE_BYTES_LO16, (K18_FDT_WORKSPACE_BYTES & 0xFFFF)
.equ K18_FDT_WORKSPACE_BYTES_HI16, (K18_FDT_WORKSPACE_BYTES >> 16)

.equ K18_FDT_TOKEN_BEGIN_NODE,       1
.equ K18_FDT_TOKEN_END_NODE,         2
.equ K18_FDT_TOKEN_PROPERTY,         3
.equ K18_FDT_TOKEN_NOP,              4
.equ K18_FDT_TOKEN_END,              9

.equ K18_FDT_STATUS_OK,              0
.equ K18_FDT_STATUS_ARGUMENT,        1
.equ K18_FDT_STATUS_HEADER,          2
.equ K18_FDT_STATUS_LAYOUT,          3
.equ K18_FDT_STATUS_RESERVATION,     4
.equ K18_FDT_STATUS_STRUCTURE,       5
.equ K18_FDT_STATUS_LIMIT,           6
.equ K18_FDT_STATUS_PROPERTY,        7
