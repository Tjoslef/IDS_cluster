#include "../include/raft_node.hpp"
#include <bits/types/struct_timeval.h>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <future>
#include <iostream>
#include <mutex>
#include <netinet/in.h>
#include <pcap/pcap.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <libssh/libssh.h>
void packet_sniffer::clientRequest(uint16_t port){
    const char* hostname = "https://portquiz.net";
    struct addrinfo hints;
    struct addrinfo* res;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int status = getaddrinfo(hostname, std::to_string(port).c_str(), &hints, &res);
        if (status != 0) {
            throw std::runtime_error("Error resolving hostname: " + std::string(gai_strerror(status)));
        }
    int sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (sock < 0) {
            freeaddrinfo(res);
            throw std::runtime_error("Error creating socket.");
        }

        if (connect(sock, res->ai_addr, res->ai_addrlen) < 0) {
            freeaddrinfo(res);
            close(sock);
            throw std::runtime_error("Connection failed.");
        }
        // Free the allocated memory for the address info
        freeaddrinfo(res);
        close(sock);
}
void packet_handler_callback(u_char* user, const struct pcap_pkthdr* pkthdr, const u_char* packet) {
    auto* sniffer = reinterpret_cast<packet_sniffer*>(user);
    sniffer->packet_handler(user, pkthdr, packet,sniffer->getPort());
}
int packet_sniffer::sniffer() {
    pcap_if_t *all_devs;
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle;
    uint16_t port;
    std::string filter_exp;
    auto shared_node = node.lock();
    if (!shared_node) {
           std::cerr << "error: owner RaftNode no longer exists" << std::endl;
           return 1;
       }
    switch (shared_node->id) {
       case 1:{
           port = 80;
           filter_exp = "port 80";
           break;
       }
       case 2:{
            port = 443;
            filter_exp = "port 443";
            break;
       }
       case 3:{
           port = 21;
           filter_exp = "port 21";
           break;
       }
       case 4:{
           port = 53;
           filter_exp = "port 53";
           break;
       }
       case 5:{
           port = 25;
           filter_exp = "port 23";
           break;
       }
       case 0:{
           auto self = shared_from_this();
           std::thread([self,port](){
               self->ssh_server();
           }).detach();
           return 0;
       }
       default:
        break;

        }
    setPort(port);
    struct bpf_program fp;
    if (pcap_findalldevs(&all_devs, errbuf) == -1) {
           std::cerr << "Error in pcap_findalldevs: " << errbuf << std::endl;
           return 1;
    }
    pcap_if_t* dev = all_devs;
       if (!dev) {
           std::cerr << "No devices found." << std::endl;
           pcap_freealldevs(all_devs);
           return 1;
       }

    handle = pcap_open_live(dev->name, BUFSIZ, 1, 1000, errbuf);
    if (handle == nullptr) {
        std::cerr << "Couldn't open device " << dev->name << ": " << errbuf << std::endl;
        return 1;
    }
    if (pcap_compile(handle, &fp, filter_exp.c_str(), 0, PCAP_NETMASK_UNKNOWN) == -1) {
            std::cerr << "Couldn't parse filter " << filter_exp << ": " << pcap_geterr(handle) << std::endl;
            pcap_freealldevs(all_devs);
            pcap_close(handle);
            return 1;
        }
    if (pcap_setfilter(handle, &fp) == -1) {
            std::cerr << "Couldn't install filter " << filter_exp << ": " << pcap_geterr(handle) << std::endl;
            pcap_freealldevs(all_devs);
            pcap_close(handle);
            return 1;
        }
    auto self = shared_from_this();
    std::thread([self,port](){
        self->clientRequest(port);
    }).detach();
    std::thread([self,port,handle](){
        pcap_loop(handle, -1, packet_handler_callback, reinterpret_cast<u_char*>(self.get()));
        pcap_close(handle);
    }).detach();
    pcap_freealldevs(all_devs);
    pcap_freecode(&fp);

    return 0;
}
void packet_sniffer::packet_handler(u_char *user, const struct pcap_pkthdr *pkthdr, const u_char *packet,uint16_t port) {
    auto *sniffer = reinterpret_cast<packet_sniffer*>(user);
    std::lock_guard<std::mutex> lock(sniffer->mutex_packet);
    const struct iphdr *ip_header = (const struct iphdr*)(packet + 14);
    const struct tcphdr *tcp_header = (const struct tcphdr*)(packet + 14 + (ip_header->ihl * 4));
    if (ntohs(tcp_header->th_dport) == port || ntohs(tcp_header->th_sport) == port) {
        uint32_t src_ip = ip_header->saddr;
        uint32_t dst_ip = ip_header->daddr;
        uint16_t src_port = ntohs(tcp_header->th_sport);
        uint16_t dst_port = ntohs(tcp_header->th_dport);
        uint8_t  proto    = ip_header->protocol;
        flow_key key = std::make_tuple(src_ip, dst_ip, src_port, dst_port, proto);
        if (tcp_header->syn && !tcp_header->ack) {
            sniffer->syn_timestamps[key] = pkthdr->ts;
        }
        if (tcp_header->syn && tcp_header->ack) {
            flow_key reverse_key = std::make_tuple(dst_ip, src_ip, dst_port, src_port, proto);
            auto it = sniffer->syn_timestamps.find(reverse_key);
            if(it != sniffer->syn_timestamps.end()){
                struct timeval syn_ts = it->second;
                struct timeval synack_ts = pkthdr->ts;
                long latency_us =
                (synack_ts.tv_sec - syn_ts.tv_sec) * 1000000L +
                (synack_ts.tv_usec - syn_ts.tv_usec);
                sniffer->syn_timestamps.erase(it);
                sniffer->latency = latency_us;
                ready = true;
                cv_sniff.notify_one();
        }

        }
    }
}
int verify_knownhost(ssh_session session)
{
    enum ssh_known_hosts_e state;
    unsigned char *hash = NULL;
    ssh_key srv_pubkey = NULL;
    size_t hlen;
    char buf[10];
    char *hexa;
    char *p;
    int cmp;
    int rc;

    rc = ssh_get_server_publickey(session, &srv_pubkey);
    if (rc < 0) {
        return -1;
    }

    rc = ssh_get_publickey_hash(srv_pubkey,
                                SSH_PUBLICKEY_HASH_SHA1,
                                &hash,
                                &hlen);
    ssh_key_free(srv_pubkey);
    if (rc < 0) {
        return -1;
    }

    state = ssh_session_is_known_server(session);
    switch (state) {
        case SSH_KNOWN_HOSTS_OK:

            break;
        case SSH_KNOWN_HOSTS_CHANGED:
        char *hexa_hash;
        hexa_hash = ssh_get_hexa(hash, hlen);
        if (hexa_hash) {
            ssh_string_free_char(hexa_hash);
        }
        ssh_clean_pubkey_hash(&hash);
        return -1;
        case SSH_KNOWN_HOSTS_OTHER:
            ssh_clean_pubkey_hash(&hash);

            return -1;
        case SSH_KNOWN_HOSTS_NOT_FOUND:


        case SSH_KNOWN_HOSTS_UNKNOWN:
            hexa = ssh_get_hexa(hash, hlen);
            ssh_string_free_char(hexa);
            ssh_clean_pubkey_hash(&hash);
            p = fgets(buf, sizeof(buf), stdin);
            if (p == NULL) {
                return -1;
            }

            cmp = strncasecmp(buf, "yes", 3);
            if (cmp != 0) {
                return -1;
            }

            rc = ssh_session_update_known_hosts(session);
            if (rc < 0) {
                return -1;
            }

            break;
        case SSH_KNOWN_HOSTS_ERROR:
            ssh_clean_pubkey_hash(&hash);
            return -1;
    }

    ssh_clean_pubkey_hash(&hash);
    return 0;
}
void packet_sniffer::ssh_server(){
    ssh_session my_ssh_session;
    int rc;
    my_ssh_session = ssh_new();
    if (my_ssh_session == NULL)
      exit(-1);
    ssh_options_set(my_ssh_session, SSH_OPTIONS_HOST, "localhost");
    auto start = std::chrono::system_clock::now();
    rc = ssh_connect(my_ssh_session);
    if (rc != SSH_OK)
    {
      fprintf(stderr, "Error connecting to localhost: %s\n",
              ssh_get_error(my_ssh_session));
      exit(-1);
    }
    if (verify_knownhost(my_ssh_session) < 0)
    {
      ssh_disconnect(my_ssh_session);
      ssh_free(my_ssh_session);
      exit(-1);
    }
    auto end = std::chrono::system_clock::now();
    auto duration = (end-start).count();
    {
    std::lock_guard<std::mutex>lock(mutex_packet);
    this->latency = duration;
    }
    ssh_disconnect(my_ssh_session);
    ssh_free(my_ssh_session);
  }
