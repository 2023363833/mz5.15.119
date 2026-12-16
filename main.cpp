#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <sys/socket.h>
#include <linux/if_packet.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <dirent.h>
#include <ctype.h>
#include <fcntl.h>
#include <pthread.h>

#define PKT_MAX_LEN 65535
#define MAX_IP_COUNT 1024
#define MAX_DNS_CACHE 2048

int capture = 1;
int target_uid = -1;
int target_pid = -1;
FILE* pcap_file = NULL;
FILE* txt_file = NULL;
FILE* stats_file = NULL;
int total_count = 0;

unsigned char port_map[8192];
int port_count = 0;

// DNS/TLS缓存
typedef struct {
    char ip[INET6_ADDRSTRLEN];
    char domain[256];
    time_t timestamp;
} DNSCache;

DNSCache dns_cache[MAX_DNS_CACHE];
int dns_cache_count = 0;
pthread_mutex_t dns_mutex = PTHREAD_MUTEX_INITIALIZER;

// 统计结构
typedef struct {
    char ip[INET6_ADDRSTRLEN];
    char domain[256];
    int port;
    int count_tcp;
    int count_udp;
    int total_bytes;
} ConnectionStats;

ConnectionStats conn_stats[MAX_IP_COUNT];
int conn_count = 0;

void stop(int sig) {
    printf("\nSignal %d, stopping...\n", sig);
    capture = 0;
}

// DNS缓存查找
const char* lookup_dns(const char* ip) {
    pthread_mutex_lock(&dns_mutex);
    for (int i = 0; i < dns_cache_count; i++) {
        if (strcmp(dns_cache[i].ip, ip) == 0) {
            if (time(NULL) - dns_cache[i].timestamp < 300) {
                pthread_mutex_unlock(&dns_mutex);
                return dns_cache[i].domain;
            }
        }
    }
    pthread_mutex_unlock(&dns_mutex);
    return NULL;
}

// 添加DNS缓存
void add_dns_cache(const char* ip, const char* domain) {
    pthread_mutex_lock(&dns_mutex);
    
    for (int i = 0; i < dns_cache_count; i++) {
        if (strcmp(dns_cache[i].ip, ip) == 0 && 
            strcmp(dns_cache[i].domain, domain) == 0) {
            dns_cache[i].timestamp = time(NULL);
            pthread_mutex_unlock(&dns_mutex);
            return;
        }
    }
    
    if (dns_cache_count < MAX_DNS_CACHE) {
        strncpy(dns_cache[dns_cache_count].ip, ip, INET6_ADDRSTRLEN - 1);
        strncpy(dns_cache[dns_cache_count].domain, domain, 255);
        dns_cache[dns_cache_count].timestamp = time(NULL);
        dns_cache_count++;
    } else {
        int oldest = 0;
        for (int i = 1; i < dns_cache_count; i++) {
            if (dns_cache[i].timestamp < dns_cache[oldest].timestamp) {
                oldest = i;
            }
        }
        strncpy(dns_cache[oldest].ip, ip, INET6_ADDRSTRLEN - 1);
        strncpy(dns_cache[oldest].domain, domain, 255);
        dns_cache[oldest].timestamp = time(NULL);
    }
    
    pthread_mutex_unlock(&dns_mutex);
}

// ========== TLS SNI 解析 ==========

void parse_tls_sni(const unsigned char* data, int len, const char* src_ip, const char* dst_ip) {
    // TLS Record: ContentType(1) + Version(2) + Length(2) = 5字节头
    // ClientHello: HandshakeType(1) + Length(3) + Version(2) + Random(32) = 38字节
    // 最少需要: 5 + 38 = 43字节
    if (len < 43) return;
    
    // 检查 ContentType == 0x16 (Handshake)
    if (data[0] != 0x16) return;
    
    // 检查 HandshakeType == 0x01 (ClientHello)
    if (data[5] != 0x01) return;
    
    int pos = 11 + 32; // 跳过: Record Header(5) + Handshake Header(4) + Client Version(2) + Random(32) = 43
    
    if (pos + 1 >= len) return;
    
    // 跳过 Session ID
    int session_id_len = data[pos++];
    pos += session_id_len;
    if (pos + 2 >= len) return;
    
    // 跳过 Cipher Suites
    int cipher_suites_len = (data[pos] << 8) | data[pos+1];
    pos += 2 + cipher_suites_len;
    if (pos + 1 >= len) return;
    
    // 跳过 Compression Methods
    int comp_methods_len = data[pos++];
    pos += comp_methods_len;
    if (pos + 2 >= len) return;
    
    // 解析 Extensions
    int extensions_len = (data[pos] << 8) | data[pos+1];
    pos += 2;
    int ext_end = pos + extensions_len;
    if (ext_end > len) ext_end = len;
    
    while (pos + 4 <= ext_end) {
        int ext_type = (data[pos] << 8) | data[pos+1];
        int ext_len = (data[pos+2] << 8) | data[pos+3];
        pos += 4;
        
        if (pos + ext_len > ext_end) break;
        
        // SNI Extension (type 0x0000)
        if (ext_type == 0x0000 && ext_len >= 5) {
            // SNI 结构: ServerNameListLength(2) + ServerNameType(1) + ServerNameLength(2) + ServerName
            int sni_list_len = (data[pos+3] << 8) | data[pos+4];
            int sni_pos = pos + 5;
            int sni_end = sni_pos + sni_list_len;
            
            while (sni_pos + 3 <= sni_end && sni_pos + 3 <= pos + ext_len) {
                int name_type = data[sni_pos];
                int name_len = (data[sni_pos+1] << 8) | data[sni_pos+2];
                sni_pos += 3;
                
                // name_type == 0 表示 DNS Hostname
                if (name_type == 0 && name_len > 0 && sni_pos + name_len <= sni_end) {
                    char domain[256] = {0};
                    int copy_len = name_len < 255 ? name_len : 255;
                    memcpy(domain, data + sni_pos, copy_len);
                    domain[copy_len] = '\0';
                    
                    // 关联到目标IP（服务器通常是dst_ip，但也可能是src_ip）
                    add_dns_cache(dst_ip, domain);
                    printf("  TLS SNI: %s -> %s\n", dst_ip, domain);
                    return;
                }
                sni_pos += name_len;
            }
        }
        pos += ext_len;
    }
}

// ========== DNS 解析 ==========

void parse_dns_packet(const unsigned char* data, int len) {
    if (len < 12) return;
    
    unsigned short flags = (data[2] << 8) | data[3];
    unsigned short ancount = (data[6] << 8) | data[7];
    
    // 只处理响应包(QR=1)且有回答
    if (!(flags & 0x8000) || ancount == 0) return;
    
    // 跳过问题部分
    int pos = 12;
    while (pos < len && data[pos] != 0) {
        if ((data[pos] & 0xC0) == 0xC0) {
            pos += 2;
            break;
        }
        pos += data[pos] + 1;
    }
    if (data[pos] == 0) pos++;
    pos += 4; // QTYPE + QCLASS
    
    // 提取域名
    char domain[256] = {0};
    int save_pos = 12;
    int domain_pos = 0;
    while (save_pos < len && data[save_pos] != 0) {
        if ((data[save_pos] & 0xC0) == 0xC0) break;
        int label_len = data[save_pos++];
        if (domain_pos > 0) domain[domain_pos++] = '.';
        for (int i = 0; i < label_len && save_pos < len; i++) {
            domain[domain_pos++] = data[save_pos++];
        }
    }
    
    // 解析回答部分
    for (int a = 0; a < ancount && pos < len; a++) {
        if ((data[pos] & 0xC0) == 0xC0) {
            pos += 2;
        } else {
            while (pos < len && data[pos] != 0) {
                if ((data[pos] & 0xC0) == 0xC0) {
                    pos += 2;
                    break;
                }
                pos += data[pos] + 1;
            }
            if (pos < len && data[pos] == 0) pos++;
        }
        
        if (pos + 10 > len) break;
        
        unsigned short type = (data[pos] << 8) | data[pos+1];
        pos += 8; // 跳过 CLASS 和 TTL
        unsigned short rdlength = (data[pos] << 8) | data[pos+1];
        pos += 2;
        
        if (pos + rdlength > len) break;
        
        if (type == 1 && rdlength == 4) {
            char ip[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET, data + pos, ip, sizeof(ip));
            add_dns_cache(ip, domain);
            printf("  DNS: %s -> %s\n", domain, ip);
        }
        else if (type == 28 && rdlength == 16) {
            char ip[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, data + pos, ip, sizeof(ip));
            add_dns_cache(ip, domain);
            printf("  DNS: %s -> %s\n", domain, ip);
        }
        
        pos += rdlength;
    }
}

int get_pid_uid(const char* package) {
    DIR* dir = opendir("/proc");
    if (!dir) return -1;
    
    struct dirent* entry;
    char path[256], line[256];
    
    while ((entry = readdir(dir)) != NULL) {
        if (!isdigit(entry->d_name[0])) continue;
        
        sprintf(path, "/proc/%s/cmdline", entry->d_name);
        FILE* f = fopen(path, "r");
        if (f) {
            char cmd[256] = {0};
            int len = fread(cmd, 1, sizeof(cmd)-1, f);
            fclose(f);
            for (int i = 0; i < len; i++) if (cmd[i] == '\0') cmd[i] = ' ';
            
            if (strstr(cmd, package)) {
                target_pid = atoi(entry->d_name);
                printf("Found PID: %d\n", target_pid);
                
                sprintf(path, "/proc/%s/status", entry->d_name);
                f = fopen(path, "r");
                if (f) {
                    while (fgets(line, sizeof(line), f)) {
                        if (strncmp(line, "Uid:", 4) == 0) {
                            int uid;
                            sscanf(line, "Uid: %d", &uid);
                            fclose(f);
                            closedir(dir);
                            printf("UID: %d\n", uid);
                            return uid;
                        }
                    }
                    fclose(f);
                }
            }
        }
    }
    closedir(dir);
    return -1;
}

void update_ports() {
    port_count = 0;
    memset(port_map, 0, sizeof(port_map));
    
    char path[256];
    const char* files[] = {"tcp", "tcp6", "udp", "udp6"};
    
    for (int i = 0; i < 4; i++) {
        sprintf(path, "/proc/%d/net/%s", target_pid, files[i]);
        FILE* f = fopen(path, "r");
        if (!f) continue;
        
        char line[512];
        fgets(line, sizeof(line), f);
        
        while (fgets(line, sizeof(line), f)) {
            char local_str[64], remote_str[64];
            if (sscanf(line, "%*d: %63s %63s", local_str, remote_str) >= 2) {
                const char* addrs[] = {local_str, remote_str};
                for (int a = 0; a < 2; a++) {
                    const char* colon = strrchr(addrs[a], ':');
                    if (colon) {
                        int port;
                        sscanf(colon + 1, "%X", &port);
                        if (port > 0 && port < 65536) {
                            int byte_idx = port / 8;
                            int bit_idx = port % 8;
                            if (!(port_map[byte_idx] & (1 << bit_idx))) {
                                port_map[byte_idx] |= (1 << bit_idx);
                                port_count++;
                            }
                        }
                    }
                }
            }
        }
        fclose(f);
    }
}

// ========== 统计更新 ==========

void update_stats(const char* ip, int port, int is_tcp, int bytes) {
    for (int i = 0; i < conn_count; i++) {
        if (strcmp(conn_stats[i].ip, ip) == 0 && conn_stats[i].port == port) {
            if (is_tcp) conn_stats[i].count_tcp++;
            else conn_stats[i].count_udp++;
            conn_stats[i].total_bytes += bytes;
            return;
        }
    }
    
    if (conn_count < MAX_IP_COUNT) {
        strncpy(conn_stats[conn_count].ip, ip, INET6_ADDRSTRLEN - 1);
        conn_stats[conn_count].port = port;
        conn_stats[conn_count].count_tcp = is_tcp ? 1 : 0;
        conn_stats[conn_count].count_udp = is_tcp ? 0 : 1;
        conn_stats[conn_count].total_bytes = bytes;
        
        const char* domain = lookup_dns(ip);
        if (domain) {
            strncpy(conn_stats[conn_count].domain, domain, 255);
        } else {
            conn_stats[conn_count].domain[0] = '\0';
        }
        
        conn_count++;
    }
}

void save_stats() {
    if (!stats_file) return;
    
    fseek(stats_file, 0, SEEK_SET);
    ftruncate(fileno(stats_file), 0);
    
    fprintf(stats_file, "=== Connection Statistics ===\n");
    fprintf(stats_file, "Total packets: %d\n", total_count);
    fprintf(stats_file, "Unique connections: %d\n", conn_count);
    fprintf(stats_file, "DNS/TLS cache entries: %d\n\n", dns_cache_count);
    
    // 按总字节数排序
    for (int i = 0; i < conn_count - 1; i++) {
        for (int j = i + 1; j < conn_count; j++) {
            if (conn_stats[j].total_bytes > conn_stats[i].total_bytes) {
                ConnectionStats tmp = conn_stats[i];
                conn_stats[i] = conn_stats[j];
                conn_stats[j] = tmp;
            }
        }
    }
    
    fprintf(stats_file, "%-40s %-30s %-8s %-6s %-6s %-10s\n", 
           "IP", "Domain", "Port", "TCP", "UDP", "Bytes");
    fprintf(stats_file, "%-40s %-30s %-8s %-6s %-6s %-10s\n",
           "----------------------------------------", 
           "------------------------------",
           "--------", "------", "------", "----------");
    
    for (int i = 0; i < conn_count; i++) {
        fprintf(stats_file, "%-40s %-30s %-8d %-6d %-6d %-10d\n",
               conn_stats[i].ip,
               conn_stats[i].domain[0] ? conn_stats[i].domain : "-",
               conn_stats[i].port,
               conn_stats[i].count_tcp,
               conn_stats[i].count_udp,
               conn_stats[i].total_bytes);
    }
    
    fflush(stats_file);
}

// ========== 解析函数 ==========

void print_hex(FILE* f, unsigned char* data, int len, int max_display) {
    int display_len = len < max_display ? len : max_display;
    for (int i = 0; i < display_len; i += 16) {
        fprintf(f, "  %04x: ", i);
        for (int j = 0; j < 16; j++) {
            if (i + j < display_len) {
                fprintf(f, "%02x ", data[i + j]);
            } else {
                fprintf(f, "   ");
            }
        }
        fprintf(f, " |");
        for (int j = 0; j < 16 && i + j < display_len; j++) {
            if (isprint(data[i + j])) {
                fprintf(f, "%c", data[i + j]);
            } else {
                fprintf(f, ".");
            }
        }
        fprintf(f, "|\n");
    }
    if (len > max_display) {
        fprintf(f, "  ... (%d bytes total)\n", len);
    }
}

void extract_strings(FILE* f, unsigned char* data, int len) {
    int j = 0;
    char str[256];
    for (int i = 0; i < len && j < 255; i++) {
        if (isprint(data[i]) || data[i] == '\n' || data[i] == '\r' || data[i] == '\t') {
            str[j++] = data[i];
        } else {
            if (j > 3) {
                str[j] = '\0';
                fprintf(f, "  String: %s\n", str);
            }
            j = 0;
        }
    }
    if (j > 3) {
        str[j] = '\0';
        fprintf(f, "  String: %s\n", str);
    }
}

void parse_ethernet(FILE* f, unsigned char* data) {
    fprintf(f, "=== Ethernet Header ===\n");
    fprintf(f, "  DST MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           data[0], data[1], data[2], data[3], data[4], data[5]);
    fprintf(f, "  SRC MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           data[6], data[7], data[8], data[9], data[10], data[11]);
    fprintf(f, "  Type: 0x%04x\n", (data[12] << 8) | data[13]);
}

void parse_ipv4(FILE* f, unsigned char* data) {
    int version = (data[0] >> 4) & 0x0F;
    int hdr_len = (data[0] & 0x0F) * 4;
    int tos = data[1];
    int total_len = (data[2] << 8) | data[3];
    int id = (data[4] << 8) | data[5];
    int flags = (data[6] >> 5) & 0x07;
    int offset = ((data[6] & 0x1F) << 8) | data[7];
    int ttl = data[8];
    int protocol = data[9];
    int checksum = (data[10] << 8) | data[11];
    
    fprintf(f, "=== IPv4 Header ===\n");
    fprintf(f, "  Version: %d\n", version);
    fprintf(f, "  Header Length: %d bytes\n", hdr_len);
    fprintf(f, "  TOS: 0x%02x\n", tos);
    fprintf(f, "  Total Length: %d\n", total_len);
    fprintf(f, "  ID: 0x%04x\n", id);
    fprintf(f, "  Flags: 0x%x%s%s%s\n", flags,
           flags & 0x04 ? " (DF)" : "",
           flags & 0x02 ? " (MF)" : "",
           flags & 0x01 ? " (Reserved)" : "");
    fprintf(f, "  Fragment Offset: %d\n", offset);
    fprintf(f, "  TTL: %d\n", ttl);
    fprintf(f, "  Protocol: %d (%s)\n", protocol,
           protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : protocol == 1 ? "ICMP" : "Other");
    fprintf(f, "  Checksum: 0x%04x\n", checksum);
    
    struct in_addr addr;
    memcpy(&addr, data + 12, 4);
    fprintf(f, "  SRC IP: %s\n", inet_ntoa(addr));
    memcpy(&addr, data + 16, 4);
    fprintf(f, "  DST IP: %s\n", inet_ntoa(addr));
}

void parse_ipv6(FILE* f, unsigned char* data) {
    struct ip6_hdr* ip6 = (struct ip6_hdr*)data;
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    
    inet_ntop(AF_INET6, &ip6->ip6_src, src, sizeof(src));
    inet_ntop(AF_INET6, &ip6->ip6_dst, dst, sizeof(dst));
    
    fprintf(f, "=== IPv6 Header ===\n");
    fprintf(f, "  Version: 6\n");
    fprintf(f, "  Traffic Class: 0x%02x\n", (ip6->ip6_flow >> 20) & 0xFF);
    fprintf(f, "  Flow Label: 0x%05x\n", ntohl(ip6->ip6_flow) & 0xFFFFF);
    fprintf(f, "  Payload Length: %d\n", ntohs(ip6->ip6_plen));
    fprintf(f, "  Next Header: %d (%s)\n", ip6->ip6_nxt,
           ip6->ip6_nxt == 6 ? "TCP" : ip6->ip6_nxt == 17 ? "UDP" : 
           ip6->ip6_nxt == 58 ? "ICMPv6" : "Other");
    fprintf(f, "  Hop Limit: %d\n", ip6->ip6_hlim);
    fprintf(f, "  SRC IP: %s\n", src);
    fprintf(f, "  DST IP: %s\n", dst);
}

void parse_tcp(FILE* f, unsigned char* data) {
    int src_port = (data[0] << 8) | data[1];
    int dst_port = (data[2] << 8) | data[3];
    unsigned int seq = *(unsigned int*)(data + 4);
    unsigned int ack = *(unsigned int*)(data + 8);
    int hdr_len = ((data[12] >> 4) & 0x0F) * 4;
    int flags = data[13];
    int window = (data[14] << 8) | data[15];
    int checksum = (data[16] << 8) | data[17];
    int urgent = (data[18] << 8) | data[19];
    
    fprintf(f, "=== TCP Header ===\n");
    fprintf(f, "  SRC Port: %d\n", src_port);
    fprintf(f, "  DST Port: %d\n", dst_port);
    fprintf(f, "  Sequence Number: %u\n", seq);
    fprintf(f, "  ACK Number: %u\n", ack);
    fprintf(f, "  Header Length: %d bytes\n", hdr_len);
    fprintf(f, "  Flags: 0x%02x [", flags);
    if (flags & 0x01) fprintf(f, "FIN ");
    if (flags & 0x02) fprintf(f, "SYN ");
    if (flags & 0x04) fprintf(f, "RST ");
    if (flags & 0x08) fprintf(f, "PSH ");
    if (flags & 0x10) fprintf(f, "ACK ");
    if (flags & 0x20) fprintf(f, "URG ");
    fprintf(f, "]\n");
    fprintf(f, "  Window: %d\n", window);
    fprintf(f, "  Checksum: 0x%04x\n", checksum);
    fprintf(f, "  Urgent Pointer: %d\n", urgent);
    
    if (hdr_len > 20) {
        fprintf(f, "  Options (%d bytes): ", hdr_len - 20);
        for (int i = 20; i < hdr_len; i++) {
            fprintf(f, "%02x ", data[i]);
        }
        fprintf(f, "\n");
    }
}

void parse_udp(FILE* f, unsigned char* data) {
    int src_port = (data[0] << 8) | data[1];
    int dst_port = (data[2] << 8) | data[3];
    int length = (data[4] << 8) | data[5];
    int checksum = (data[6] << 8) | data[7];
    
    fprintf(f, "=== UDP Header ===\n");
    fprintf(f, "  SRC Port: %d\n", src_port);
    fprintf(f, "  DST Port: %d\n", dst_port);
    fprintf(f, "  Length: %d\n", length);
    fprintf(f, "  Checksum: 0x%04x\n", checksum);
}

void parse_packet(unsigned char* buf, int len) {
    if (!txt_file) return;
    
    fprintf(txt_file, "\n===========================================\n");
    fprintf(txt_file, "Packet #%d (len=%d)\n", total_count + 1, len);
    fprintf(txt_file, "===========================================\n");
    
    int offset = 0;
    char src_ip[INET6_ADDRSTRLEN] = "", dst_ip[INET6_ADDRSTRLEN] = "";
    int src_port = 0, dst_port = 0;
    int is_tcp = 0;
    
    // 检查以太网头
    if (len >= 14) {
        unsigned short eth_type = (buf[12] << 8) | buf[13];
        if (eth_type == 0x0800 || eth_type == 0x86DD) {
            parse_ethernet(txt_file, buf);
            offset = 14;
        }
    }
    
    // 解析IP头
    if (len - offset >= 40) {
        int version = (buf[offset] >> 4) & 0x0F;
        
        if (version == 4 && len - offset >= 20) {
            // IPv4
            unsigned char* ip_data = buf + offset;
            struct in_addr addr;
            memcpy(&addr, ip_data + 12, 4);
            inet_ntop(AF_INET, &addr, src_ip, sizeof(src_ip));
            memcpy(&addr, ip_data + 16, 4);
            inet_ntop(AF_INET, &addr, dst_ip, sizeof(dst_ip));
            
            parse_ipv4(txt_file, ip_data);
            int ip_hdr_len = (ip_data[0] & 0x0F) * 4;
            int protocol = ip_data[9];
            offset += ip_hdr_len;
            
            if (protocol == 6 && len - offset >= 20) {
                is_tcp = 1;
                parse_tcp(txt_file, buf + offset);
                src_port = (buf[offset] << 8) | buf[offset+1];
                dst_port = (buf[offset+2] << 8) | buf[offset+3];
                int tcp_hdr_len = ((buf[offset+12] >> 4) & 0x0F) * 4;
                offset += tcp_hdr_len;
                
                // 检查TLS ClientHello
                int payload_len = len - offset;
                if (payload_len > 43 && buf[offset] == 0x16) {
                    parse_tls_sni(buf + offset, payload_len, src_ip, dst_ip);
                }
            }
            else if (protocol == 17 && len - offset >= 8) {
                parse_udp(txt_file, buf + offset);
                src_port = (buf[offset] << 8) | buf[offset+1];
                dst_port = (buf[offset+2] << 8) | buf[offset+3];
                
                // DNS检查
                if (src_port == 53 || dst_port == 53) {
                    parse_dns_packet(buf + offset, len - offset);
                }
                
                offset += 8;
            }
        }
        else if (version == 6) {
            // IPv6
            struct ip6_hdr* ip6 = (struct ip6_hdr*)(buf + offset);
            inet_ntop(AF_INET6, &ip6->ip6_src, src_ip, sizeof(src_ip));
            inet_ntop(AF_INET6, &ip6->ip6_dst, dst_ip, sizeof(dst_ip));
            
            parse_ipv6(txt_file, buf + offset);
            int next_header = ip6->ip6_nxt;
            offset += 40;
            
            // 处理扩展头
            while (next_header == 0 || next_header == 43 || next_header == 44 || 
                   next_header == 51 || next_header == 60 || next_header == 135) {
                if (len - offset < 8) break;
                int ext_len = (buf[offset+1] + 1) * 8;
                next_header = buf[offset];
                offset += ext_len;
            }
            
            if (next_header == 6 && len - offset >= 20) {
                is_tcp = 1;
                parse_tcp(txt_file, buf + offset);
                src_port = (buf[offset] << 8) | buf[offset+1];
                dst_port = (buf[offset+2] << 8) | buf[offset+3];
                int tcp_hdr_len = ((buf[offset+12] >> 4) & 0x0F) * 4;
                offset += tcp_hdr_len;
                
                // 检查TLS ClientHello
                int payload_len = len - offset;
                if (payload_len > 43 && buf[offset] == 0x16) {
                    parse_tls_sni(buf + offset, payload_len, src_ip, dst_ip);
                }
            }
            else if (next_header == 17 && len - offset >= 8) {
                parse_udp(txt_file, buf + offset);
                src_port = (buf[offset] << 8) | buf[offset+1];
                dst_port = (buf[offset+2] << 8) | buf[offset+3];
                
                // DNS检查
                if (src_port == 53 || dst_port == 53) {
                    parse_dns_packet(buf + offset, len - offset);
                }
                
                offset += 8;
            }
        }
    }
    
    // 更新统计
    if (src_port > 0) {
        update_stats(src_ip, src_port, is_tcp, len);
        update_stats(dst_ip, dst_port, is_tcp, len);
    }
    
    // 打印payload
    int payload_len = len - offset;
    if (payload_len > 0) {
        fprintf(txt_file, "=== Payload (%d bytes) ===\n", payload_len);
        print_hex(txt_file, buf + offset, payload_len, 256);
        extract_strings(txt_file, buf + offset, payload_len);
    } else {
        fprintf(txt_file, "=== No Payload ===\n");
    }
    
    fflush(txt_file);
    
    if (total_count % 10 == 0) {
        save_stats();
    }
}

int is_target_packet(unsigned char* buf, int len) {
    int offset = 0;
    int ip_version = 0;
    int protocol = 0;
    struct iphdr* ip = NULL;
    struct ip6_hdr* ip6 = NULL;
    
    if (len >= 14) {
        unsigned short eth_type = (buf[12] << 8) | buf[13];
        if (eth_type == 0x0800) {
            ip_version = 4;
            offset = 14;
        } else if (eth_type == 0x86DD) {
            ip_version = 6;
            offset = 14;
        } else {
            if (len >= (int)sizeof(struct iphdr)) {
                ip = (struct iphdr*)buf;
                if (ip->version == 4) ip_version = 4;
            }
        }
    } else if (len >= (int)sizeof(struct iphdr)) {
        ip = (struct iphdr*)buf;
        if (ip->version == 4) ip_version = 4;
    }
    
    if (ip_version == 0) return 0;
    
    int src_port = 0, dst_port = 0;
    
    if (ip_version == 4) {
        if (!ip) ip = (struct iphdr*)(buf + offset);
        if (ip->version != 4) return 0;
        protocol = ip->protocol;
        int hdr_len = ip->ihl * 4;
        
        if (protocol == IPPROTO_TCP && len >= offset + hdr_len + (int)sizeof(struct tcphdr)) {
            struct tcphdr* tcp = (struct tcphdr*)(buf + offset + hdr_len);
            src_port = ntohs(tcp->source);
            dst_port = ntohs(tcp->dest);
        } else if (protocol == IPPROTO_UDP && len >= offset + hdr_len + (int)sizeof(struct udphdr)) {
            struct udphdr* udp = (struct udphdr*)(buf + offset + hdr_len);
            src_port = ntohs(udp->source);
            dst_port = ntohs(udp->dest);
        }
    } else if (ip_version == 6) {
        ip6 = (struct ip6_hdr*)(buf + offset);
        protocol = ip6->ip6_nxt;
        int hdr_len = 40;
        
        int next = protocol;
        while (next == 0 || next == 43 || next == 44 || 
               next == 51 || next == 60 || next == 135) {
            if (len < offset + hdr_len + 8) return 0;
            int ext_len = (buf[offset + hdr_len + 1] + 1) * 8;
            next = buf[offset + hdr_len];
            hdr_len += ext_len;
        }
        protocol = next;
        
        if (protocol == IPPROTO_TCP && len >= offset + hdr_len + (int)sizeof(struct tcphdr)) {
            struct tcphdr* tcp = (struct tcphdr*)(buf + offset + hdr_len);
            src_port = ntohs(tcp->source);
            dst_port = ntohs(tcp->dest);
        } else if (protocol == IPPROTO_UDP && len >= offset + hdr_len + (int)sizeof(struct udphdr)) {
            struct udphdr* udp = (struct udphdr*)(buf + offset + hdr_len);
            src_port = ntohs(udp->source);
            dst_port = ntohs(udp->dest);
        }
    }
    
    if (src_port > 0 && src_port < 65536) {
        if (port_map[src_port/8] & (1 << (src_port%8))) return 1;
    }
    if (dst_port > 0 && dst_port < 65536) {
        if (port_map[dst_port/8] & (1 << (dst_port%8))) return 1;
    }
    
    return 0;
}

int main(int argc, char* argv[]) {
    printf("===== PacketCapture v7.0 (TLS SNI + DNS) =====\n");
    
    if (geteuid() != 0) {
        printf("ERROR: Need root!\n");
        return -1;
    }
    
    system("mkdir -p /sdcard/capture");
    
    const char* target_pkg = "com.levelinfinite.sgameGlobal.midaspay";
    if (argc > 1) target_pkg = argv[1];
    printf("Target: %s\n", target_pkg);
    
    int wait = 0;
    while (target_uid < 0 && wait < 60) {
        target_uid = get_pid_uid(target_pkg);
        if (target_uid < 0) { sleep(1); wait++; }
    }
    
    if (target_uid < 0) {
        printf("ERROR: Process not found!\n");
        return -1;
    }
    
    wait = 0;
    while (port_count == 0 && wait < 30) {
        update_ports();
        if (port_count == 0) { sleep(1); wait++; }
    }
    
    if (port_count == 0) {
        printf("ERROR: No ports!\n");
        return -1;
    }
    
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    fcntl(sock, F_SETFL, fcntl(sock, F_GETFL, 0) | O_NONBLOCK);
    
    char fname[256], tname[256], sname[256];
    time_t now = time(NULL);
    struct tm* tm = localtime(&now);
    sprintf(fname, "/sdcard/capture/nrc_%04d%02d%02d_%02d%02d%02d.pcap",
            tm->tm_year+1900, tm->tm_mon+1, tm->tm_mday,
            tm->tm_hour, tm->tm_min, tm->tm_sec);
    sprintf(tname, "/sdcard/capture/nrc_%04d%02d%02d_%02d%02d%02d.txt",
            tm->tm_year+1900, tm->tm_mon+1, tm->tm_mday,
            tm->tm_hour, tm->tm_min, tm->tm_sec);
    sprintf(sname, "/sdcard/capture/nrc_%04d%02d%02d_%02d%02d%02d_stats.txt",
            tm->tm_year+1900, tm->tm_mon+1, tm->tm_mday,
            tm->tm_hour, tm->tm_min, tm->tm_sec);
    
    pcap_file = fopen(fname, "wb");
    txt_file = fopen(tname, "w");
    stats_file = fopen(sname, "w");
    
    unsigned int magic = 0xa1b2c3d4;
    unsigned short vmaj = 2, vmin = 4;
    int tz = 0, sf = 0;
    unsigned int snap = PKT_MAX_LEN, lt = 1;
    fwrite(&magic, 4, 1, pcap_file);
    fwrite(&vmaj, 2, 1, pcap_file);
    fwrite(&vmin, 2, 1, pcap_file);
    fwrite(&tz, 4, 1, pcap_file);
    fwrite(&sf, 4, 1, pcap_file);
    fwrite(&snap, 4, 1, pcap_file);
    fwrite(&lt, 4, 1, pcap_file);
    fflush(pcap_file);
    
    printf("PCAP:  %s\n", fname);
    printf("TXT:   %s\n", tname);
    printf("Stats: %s\n", sname);
    printf("Ports: %d, Ctrl+C to stop\n\n", port_count);
    
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
    
    unsigned char buf[PKT_MAX_LEN];
    int counter = 0;
    
    while (capture) {
        int len = recvfrom(sock, buf, sizeof(buf), 0, NULL, NULL);
        if (len < 0) { usleep(1000); continue; }
        
        counter++;
        if (counter >= 30000) {
            update_ports();
            counter = 0;
        }
        
        if (!is_target_packet(buf, len)) continue;
        
        parse_packet(buf, len);
        
        struct timeval ts;
        gettimeofday(&ts, NULL);
        unsigned int caplen = len;
        unsigned int plen = len;
        fwrite(&ts.tv_sec, 4, 1, pcap_file);
        fwrite(&ts.tv_usec, 4, 1, pcap_file);
        fwrite(&caplen, 4, 1, pcap_file);
        fwrite(&plen, 4, 1, pcap_file);
        fwrite(buf, 1, len, pcap_file);
        fflush(pcap_file);
        
        total_count++;
        
        if (total_count % 50 == 0) {
            printf("Parsed %d packets (DNS/TLS cache: %d)\n", total_count, dns_cache_count);
        }
    }
    
    save_stats();
    
    fclose(pcap_file);
    fclose(txt_file);
    fclose(stats_file);
    close(sock);
    printf("\nDone! %d packets, DNS/TLS cache: %d -> %s\n", 
           total_count, dns_cache_count, fname);
    return 0;
}
