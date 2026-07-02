#include<rte_mbuf.h>
#include<rte_ether.h>
#include<rte_ip.h>
#include<rte_tcp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>

#include "parser.h"

static const char *find_crlf(const char *start, const char *end) {
    for(const char *p = start; p + 1 < end; p++) {
        if(p[0] == '\r' && p[1] == '\n') {
            return p;
        }
    }
    return NULL;
}

static bool is_host(const char *line, const char *line_end) {
    const char* host_lit = "Host:";
    if(line_end - line < 6) return false; // không đủ độ dài 
    for(int i = 0; i < 5; i++) {
        // so sánh với từng ký tự với host_lit 
        if(tolower((unsigned char)line[i]) != tolower((unsigned char)host_lit[i])) return false;
    }
    return true;
}

static bool is_http_version(const char *line, const char *line_end) {
    const char* http_ver_lit = "HTTP/";
    if(line_end - line < 5) return false;
    for(int i = 0; i < 5; i++) {
        if(tolower((unsigned char)line[i]) != tolower((unsigned char)http_ver_lit[i])) return false;
    }
    return true;
}


static const char *truncate_start_space(const char*line, const char* line_end) {
    while(line < line_end && (*line == ' ' || *line == '\t')) {
        line++;
    }
    return line;
}

static bool check_path_symbol(const char* path, int n) {
    while(n--) {
        if(*path == '\0') return false;
        path++;
    }
    return true;
}

static const int check_absolute_path(const char* path, int n, const char** host_start_p, const char** port, int *port_len) {
    // 3 phần: http://malware.com:80/login
    // http://
    // malware.com:80
    // /login
    const char* path_end = path + n;

    // check http://
    const char* http_lit = "http://";
    if(n <= 7 || host_start_p == NULL) return -1;
    for(int i = 0; i < 7; i++) {
        if(tolower((unsigned char)path[i]) != tolower((unsigned char)http_lit[i])) return -1;
    }

    // check host 
    const char* host_end = memchr(path + 7, '/', path_end - path - 7);
    if(host_end == NULL) host_end = path_end;
    const char* host_start = path + 7;
    if(host_start == host_end) return -1;    
    
    const char* query_start = memchr(host_start, '?', host_end - host_start);
    if(query_start == NULL) query_start = host_end;

    const char* port_start = memchr(host_start, ':', query_start - host_start);
    if(port_start == host_start) return -1;


    const char* host_name_end = host_end;

    if(port_start != NULL) {
        host_name_end = port_start;
        port_start++;
        if(port_start == query_start) return -1;
        *port = port_start;
        int port_num = 0;
        if(*port_start < '1' || *port_start > '9') return false;
        while(port_start < query_start) {
            char val = *port_start;
            if(val < '0' || val > '9') return -1;
            port_num = port_num * 10 + val - '0';
            if(port_num > 65535) return false;
            port_start++;
        }
        *port_len = query_start - *port;
    } 
    else {
        host_name_end = query_start;
    }
    *host_start_p = host_start;
    return host_name_end - host_start;
}

static const char *find_space_or_tab(
    const char *start,
    const char *end
) {
    for (const char *p = start; p < end; p++) {
        if (*p == ' ' || *p == '\t') {
            return p;
        }
    }

    return NULL;
}

static bool is_http_method(const char *start, const char *end) {
    static const char *methods[] = {
        "GET", "POST", "PUT", "DELETE", "HEAD",
        "OPTIONS", "PATCH", "CONNECT", "TRACE"
    };
    size_t method_len = (size_t)(end - start);

    for(size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        if(strlen(methods[i]) == method_len &&
           memcmp(start, methods[i], method_len) == 0) {
            return true;
        }
    }

    return false;
}

static const int check_host_header(const char* host, int n) {
    while(n > 0 && (host[n - 1] == ' ' || host[n - 1] == '\t')) {
        n--;
    }

    const char* space = find_space_or_tab(host, host + n);
    if(space != NULL) return -1;

    for(int i = 0; i < n; i++) {
        if(host[i] == '\0') return false;
    }
    return n;
}



// Ví dụ 1 request
// GET /login HTTP/1.1\r\n
// Host: malware.com\r\n
// User-Agent: curl/8.0\r\n
// Accept: */*\r\n
// ... Nhiều dòng header khác \r\n
// ...body \r\n
// ..
// \r\n
// Cần extract được request line và host header
bool parse_http(
    const uint8_t *payload,
    uint16_t payload_len,
    char *scan_target,
    size_t scan_target_size
) {
    const char *start = (const char*)payload;
    const char *end = start + payload_len;

    const char *line_end = find_crlf(start, end); // vị trí đầu tiên có \r và sau đó là \n
    if(line_end == NULL) return false;

    const char *space1 = find_space_or_tab(start, line_end);
    if(space1 != NULL && !is_http_method(start, space1)) return false;

    if(space1 == NULL) return false; // không tìm thấy space trước path

    space1 = truncate_start_space(space1, line_end);
    // while(space1 < line_end && (*space1 == ' ' || *space1 == '\t')) space1++;
    if(space1 == line_end) return false;

    const char *space2 = find_space_or_tab(space1, line_end);   
    
    const char *path = space1;
    size_t path_len = (space2 != NULL) ? space2 - path : line_end - path;

    if(path_len == 0) {
        return false;
    }

    if(space2 != NULL) {
        space2 = truncate_start_space(space2, line_end); 
        //while(space2 < line_end &&  (*space2 == ' ' || *space2 == '\t')) space2++;
        if(space2 < line_end && !is_http_version(space2, line_end)) return false;
    }

    if(!check_path_symbol(path, path_len)) return false; // path không được có ' ', '\t', '\r', '\n', '\0'

    const char *host_start = NULL;
    const char *port_abs = NULL;
    int port_len_abs = 0;
    int host_len_abs = 0;
    if(*path != '/') { // check xem đúng định dạng absolute path chưa
      host_len_abs = check_absolute_path(path, path_len, &host_start, &port_abs, &port_len_abs);
      if(host_len_abs <= 0) return false;
    }

    const char* host = NULL;
    size_t host_len = 0;

    start = line_end + 2;

    while(start < end) {
        line_end = find_crlf(start, end); // điểm cuối của dòng tiếp 
        // cần kiểm tra xem dòng này có phải host header không
        if(line_end == NULL) return false;

        if(line_end == start) {
            start = start + 2;
            return false;
        }

        if(is_host(start, line_end)) {
            host = start + 5;
            while(host < line_end && (*host == ' ' || *host == '\t')) {
                host++;
            }

            host_len = line_end - host;
            break;
        }

        start = line_end + 2;
    }

    if(host == NULL || host_len == 0) return false;

    int check_host_len = check_host_header(host, host_len);
    if(check_host_len <= 0) return false;
    host_len = (size_t)check_host_len;
    const char *host_e = host + host_len;
    const char* port = memchr(host, ':', host_e - host);
    if(port != NULL) {
        host_len = port - host;
        if(host_len == 0) return false;
        port++;
        if(port != host_e && port_len_abs != 0) {
            if(port_len_abs != host_e - port) return false;
            for(int i = 0; i < port_len_abs; i++) {
                if(port[i] != port_abs[i]) return false;
            }
        } else if(port != host_e) {
            
            int port_num = 0;
            if(*port < '1' || *port > '9') return false;
            while(port < host_e) {
                char val = *port;
                if(*port < '0' || *port > '9') return false;
                port_num = port_num * 10 + val - '0';
                if(port_num > 65535) return false;
                port++;
            }
        }
    }

    int written = -1;
    if(host_start != NULL) {
        if(host_len != host_len_abs) return false;
        for(int i = 0; i < host_len; i++) {
            if(tolower((unsigned char)host[i]) != tolower((unsigned char)host_start[i])) return false;
        }
        written = snprintf(
            scan_target,
            scan_target_size,
            "%.*s",
            (int)path_len,
            path
        );
    }
    else {
        written = snprintf(
            scan_target,
            scan_target_size,
            "http://%.*s%.*s",
            (int)host_len,
            host,
            (int)path_len,
            path
        );
    }

    if (written < 0 || (size_t)written >= scan_target_size) {
        return false;
    }

    return true;
     
}

static uint16_t read_u16(const uint8_t *p) {
    return ((uint16_t)p[0] << 8) | p[1];
}

static uint32_t read_u24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) |
           ((uint32_t)p[1] << 8) |
           p[2];
}

//TLS Record header | Handshake header | ClientHello | Extensions | SNI
//Mỗi TLS Record không có một hostname riêng.
//Hostname SNI chỉ xuất hiện trong ClientHello, thường chỉ có một lần khi bắt đầu kết nối TLS: Ví dụ payload
// Record 1: ClientHello → chứa SNI
// Record 2: ServerHello → không chứa SNI
// Record 3: Application Data → dữ liệu mã hóa, không chứa SNI đọc được
// TLS Record Header (5 byte)
// ├── Content Type       : 1 byte   // 0x16 = Handshake
// ├── Legacy Version     : 2 byte
// └── Record Length      : 2 byte (từ handshake header đến cuối record hiện tại)

// Handshake Header (4 byte)
// ├── Handshake Type     : 1 byte   // 0x01 = ClientHello
// └── Handshake Length   : 3 byte

// ClientHello
// ├── Legacy Version     : 2 byte
// ├── Random             : 32 byte
// ├── Session ID Length  : 1 byte
// ├── Session ID         : độ dài biến đổi
// ├── Cipher Suites Len  : 2 byte
// ├── Cipher Suites      : độ dài biến đổi
// ├── Compression Len    : 1 byte
// ├── Compression Methods: độ dài biến đổi
// ├── Extensions Length  : 2 byte
// └── Extensions
//     ├── Extension Type   : 2 byte
//     ├── Extension Length : 2 byte
//     └── Extension Data   : độ dài biến đổi
static bool parse_client_hello_sni(
    const uint8_t *client_hello,
    size_t client_hello_len,
    char *scan_target,
    size_t scan_target_size
) {
    const uint8_t *p = client_hello;
    const uint8_t *end = client_hello + client_hello_len;

    /* Legacy Version (2) + Random (32) + Session ID Length (1) */
    if ((size_t)(end - p) < 35) {
        return false;
    }

    p += 2 + 32;

    /* Session ID */
    uint8_t session_id_len = *p++;

    if ((size_t)(end - p) < session_id_len) {
        return false;
    }

    p += session_id_len;

    /* Cipher Suites */
    if ((size_t)(end - p) < 2) {
        return false;
    }

    uint16_t cipher_suites_len = read_u16(p);
    p += 2;

    if ((size_t)(end - p) < cipher_suites_len) {
        return false;
    }

    p += cipher_suites_len;

    /* Compression Methods */
    if (p >= end) {
        return false;
    }

    uint8_t compression_len = *p++;

    if ((size_t)(end - p) < compression_len) {
        return false;
    }

    p += compression_len;

    /* Extensions Length */
    if ((size_t)(end - p) < 2) {
        return false;
    }

    uint16_t extensions_len = read_u16(p);
    p += 2;

    if ((size_t)(end - p) < extensions_len) {
        return false;
    }

    const uint8_t *extensions_end = p + extensions_len;

    while ((size_t)(extensions_end - p) >= 4) {
        uint16_t extension_type = read_u16(p);
        uint16_t extension_len = read_u16(p + 2);
        p += 4;

        if ((size_t)(extensions_end - p) < extension_len) {
            return false;
        }

        const uint8_t *extension_end = p + extension_len;

        /* Extension type 0x0000 là SNI */
        if (extension_type == 0x0000) {
            if ((size_t)(extension_end - p) < 2) {
                return false;
            }

            uint16_t name_list_len = read_u16(p);
            p += 2;

            if ((size_t)(extension_end - p) < name_list_len) {
                return false;
            }

            const uint8_t *name_list_end = p + name_list_len;

            while ((size_t)(name_list_end - p) >= 3) {
                uint8_t name_type = p[0];
                uint16_t name_len = read_u16(p + 1);
                p += 3;

                if ((size_t)(name_list_end - p) < name_len) {
                    return false;
                }

                /* 0x00 là host_name */
                if (name_type == 0x00) {
                    if (name_len == 0) {
                        return false;
                    }

                    int written = snprintf(
                        scan_target,
                        scan_target_size,
                        "%.*s",
                        (int)name_len,
                        (const char *)p
                    );

                    if (written < 0 ||
                        (size_t)written >= scan_target_size ||
                        written != (int)name_len) {
                        return false;
                    }

                    return true;
                }

                p += name_len;
            }

            return false;
        }

        p = extension_end;
    }

    return false;
}

bool parse_tls_sni(
    const uint8_t *payload,
    uint16_t payload_len,
    char *scan_target,
    size_t scan_target_size
) {
    if (payload == NULL ||
        scan_target == NULL ||
        scan_target_size == 0) {
        return false;
    }

    const uint8_t *p = payload;
    const uint8_t *end = payload + payload_len;

    /* Duyệt từng TLS Record trong TCP payload */
    while ((size_t)(end - p) >= 5) {
        uint8_t content_type = p[0];
        uint16_t record_len = read_u16(p + 3);

        p += 5;

        if ((size_t)(end - p) < record_len) {
            return false;
        }

        const uint8_t *record_end = p + record_len;

        /* 0x16 là TLS Handshake Record */
        if (content_type == 0x16) {
            const uint8_t *handshake = p;

            /* Một record có thể chứa nhiều Handshake Message */
            while ((size_t)(record_end - handshake) >= 4) {
                uint8_t handshake_type = handshake[0];
                uint32_t handshake_len = read_u24(handshake + 1);

                handshake += 4;

                if ((size_t)(record_end - handshake) < handshake_len) {
                    return false;
                }

                /* 0x01 là ClientHello */
                if (handshake_type == 0x01) {
                    return parse_client_hello_sni(
                        handshake,
                        handshake_len,
                        scan_target,
                        scan_target_size
                    );
                }

                handshake += handshake_len;
            }
        }

        p = record_end;
    }

    return false;
}

// con trỏ data lấy từ rte_mbuf trỏ tới đầu vùng này:
/// Ethernet header | IPv4 header | TCP header | HTTP/TLS payload
// giả sử gói tin nằm trong trong 1 mbuf và không bị fragmentation
bool parser_packet(struct rte_mbuf *packet, ParsedPacket *out, char* scan_target, size_t scan_target_size) {
    if (packet == NULL || out == NULL) {
        return false;
    }

    out->type = PARSE_NON_DPI;
    out->payload = NULL;
    out->payload_len = 0;
    out->dst_port = 0;

    if (rte_pktmbuf_data_len(packet) < rte_pktmbuf_pkt_len(packet)) {
        if (rte_pktmbuf_linearize(packet) < 0) {
            return false;
        }
    }

    uint32_t packet_len = rte_pktmbuf_pkt_len(packet);
    uint32_t data_len = rte_pktmbuf_data_len(packet);
    uint8_t *data = rte_pktmbuf_mtod(packet, uint8_t *);

    /* Layer 2: Ethernet. */
    if (packet_len < sizeof(struct rte_ether_hdr) ||
        data_len < sizeof(struct rte_ether_hdr)) {
        return false;
    }

    struct rte_ether_hdr *eth_hdr = (struct rte_ether_hdr *)data;
    if (eth_hdr->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)) {
        return false;
    }

    /* Layer 3: IPv4. */
    uint32_t l2_len = sizeof(struct rte_ether_hdr);
    if (packet_len < l2_len + sizeof(struct rte_ipv4_hdr) ||
        data_len < l2_len + sizeof(struct rte_ipv4_hdr)) {
        return false;
    }

    struct rte_ipv4_hdr *ip_hdr = (struct rte_ipv4_hdr *)(data + l2_len);
    uint8_t version = ip_hdr->version_ihl >> 4;
    uint8_t ihl = ip_hdr->version_ihl & 0x0F;
    uint16_t ip_hdr_len = (uint16_t)ihl * 4;
    uint16_t ip_total_len = rte_be_to_cpu_16(ip_hdr->total_length);

    if (version != 4 || ihl < 5 || ip_total_len < ip_hdr_len ||
        packet_len < l2_len + ip_total_len ||
        data_len < l2_len + ip_total_len) {
        return false;
    }

    if (ip_hdr->next_proto_id != 6 && ip_hdr->next_proto_id != 17) {
        return false;
    }


    if (ip_hdr->next_proto_id == 17) { // UDP 
        return false;
    }

    /* Layer 4: TCP. */
    if (ip_total_len < ip_hdr_len + sizeof(struct rte_tcp_hdr)) {
        return false;
    }

    struct rte_tcp_hdr *tcp_hdr =
        (struct rte_tcp_hdr *)((uint8_t *)ip_hdr + ip_hdr_len);
    uint8_t tcp_data_off = (tcp_hdr->data_off >> 4) & 0x0F;
    uint16_t tcp_hdr_len = (uint16_t)tcp_data_off * 4;

    if (tcp_data_off < 5 || ip_total_len < ip_hdr_len + tcp_hdr_len) {
        return false;
    }

    uint16_t dst_port = rte_be_to_cpu_16(tcp_hdr->dst_port);
    out->dst_port = dst_port;

    if (dst_port == 80) {
        out->type = PARSE_HTTP;
    } else if (dst_port == 443) {
        out->type = PARSE_HTTPS;
    } else {
        return false;
    }

    /* Layer 7: HTTP data or TLS records. */
    out->payload = (uint8_t *)tcp_hdr + tcp_hdr_len;
    out->payload_len = ip_total_len - ip_hdr_len - tcp_hdr_len;
    
    bool ok = true;
    if (out->type == PARSE_HTTP) {
        ok = parse_http(
            out->payload,
            out->payload_len,
            scan_target,
            scan_target_size
        );
    } else if (out->type == PARSE_HTTPS) {
        ok = parse_tls_sni(
            out->payload,
            out->payload_len,
            scan_target,
            scan_target_size
        );
    }
    
    return ok;
}
