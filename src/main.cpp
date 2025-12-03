#include <iostream>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <errno.h>

unsigned char *create_dns_header(uint16_t id, bool qr, uint8_t opcode, bool aa,
                                 bool tc, bool rd, bool ra, uint8_t z,
                                 uint8_t rcode, uint16_t qdcount,
                                 uint16_t ancount, uint16_t nscount,
                                 uint16_t arcount)
{
    unsigned char *header = new unsigned char[12];
    uint16_t flags = 0;
    flags |= (qr ? 1 : 0) << 15;
    flags |= (opcode & 0x0F) << 11;
    flags |= (aa ? 1 : 0) << 10;
    flags |= (tc ? 1 : 0) << 9;
    flags |= (rd ? 1 : 0) << 8;
    flags |= (ra ? 1 : 0) << 7;
    flags |= (z & 0x07) << 4;
    flags |= (rcode & 0x0F);

    uint16_t net_id = htons(id);
    uint16_t net_flags = htons(flags);
    uint16_t net_qdcount = htons(qdcount);
    uint16_t net_ancount = htons(ancount);
    uint16_t net_nscount = htons(nscount);
    uint16_t net_arcount = htons(arcount);

    std::memcpy(header + 0, &net_id, sizeof(net_id));
    std::memcpy(header + 2, &net_flags, sizeof(net_flags));
    std::memcpy(header + 4, &net_qdcount, sizeof(net_qdcount));
    std::memcpy(header + 6, &net_ancount, sizeof(net_ancount));
    std::memcpy(header + 8, &net_nscount, sizeof(net_nscount));
    std::memcpy(header + 10, &net_arcount, sizeof(net_arcount));
    return header;
}

void make_dns_header(const char *buffer, unsigned char *response, bool answer)
{
    // read ID and flags from the query
    uint16_t qid_net;
    std::memcpy(&qid_net, buffer, 2);
    uint16_t qid = ntohs(qid_net);

    uint16_t flags_net;
    std::memcpy(&flags_net, buffer + 2, 2);
    uint16_t flags = ntohs(flags_net);

    // Build a response header
    bool qr = true;                          // response
    uint8_t opcode = (flags >> 11) & 0x0F;   // copy opcode
    bool aa = false;                          // mark authoritative for this toy server
    bool tc = false;
    bool rd = (flags >> 8) & 0x01;           // preserve recursion-desired
    bool ra = false;
    uint8_t z = 0;
    uint8_t rcode = (opcode != 0) ? 4 : 0;   // NOTIMP if non-zero opcode

    uint16_t qdcount_net;
    std::memcpy(&qdcount_net, buffer + 4, 2);
    uint16_t qdcount = ntohs(qdcount_net);

    // If we're going to include one A answer, set ancount = 1
    uint16_t ancount = (answer && rcode == 0) ? 1 : 0;

    unsigned char *new_header = create_dns_header(qid, qr, opcode, aa, tc, rd, ra, z, rcode, qdcount,
                                                 ancount, 0, 0);
    std::memcpy(response, new_header, 12);
    delete[] new_header;
}

// Copy the QNAME labels from buffer to response, starting at offset,
// and update offset to point just after the question in the response.
void deserialize_dns_query(const char *buffer, int &offset, unsigned char *response)
{
    // offset here is expected to be 12 (after header)
    int read_pos = offset;
    int write_pos = offset;

    // copy labels until zero length label
    while (true)
    {
        uint8_t len = static_cast<uint8_t>(buffer[read_pos++]);
        response[write_pos++] = len;
        if (len == 0) break;
        std::memcpy(response + write_pos, buffer + read_pos, len);
        read_pos += len;
        write_pos += len;
    }

    // Copy QTYPE and QCLASS from the incoming buffer (4 bytes)
    std::memcpy(response + write_pos, buffer + read_pos, 4);
    read_pos += 4;
    write_pos += 4;

    // set offset to the new write position
    offset = write_pos;
}

// Append an A-record answer that points to the question name using pointer compression (0xC0 0x0C)
void deserialize_dns_answer(int &offset, unsigned char *response)
{
    // Name: pointer to offset 0x0C (start of QNAME in message)
    response[offset++] = 0xC0;
    response[offset++] = 0x0C;

    // Type A
    uint16_t type = htons(1);
    std::memcpy(response + offset, &type, sizeof(type));
    offset += sizeof(type);

    // Class IN
    uint16_t qclass = htons(1);
    std::memcpy(response + offset, &qclass, sizeof(qclass));
    offset += sizeof(qclass);

    // TTL (300)
    uint32_t net_ttl = htonl(300);
    std::memcpy(response + offset, &net_ttl, sizeof(net_ttl));
    offset += sizeof(net_ttl);

    // RDLENGTH = 4
    uint16_t rdlength = htons(4);
    std::memcpy(response + offset, &rdlength, sizeof(rdlength));
    offset += sizeof(rdlength);

    // RDATA (8.8.8.8)
    response[offset++] = 8;
    response[offset++] = 8;
    response[offset++] = 8;
    response[offset++] = 8;
}

void deserialize_dns_message(const char *buffer, unsigned char *response, size_t &outsize) {
    // Start by building a response header; we'll answer (so pass answer=true)
    make_dns_header(buffer, response, true);

    int offset = 12; // position after header in both buffer and response
    // Copy question from buffer -> response (so the response contains the same question)
    deserialize_dns_query(buffer, offset, response);

    // Append a single A record answer using pointer compression
    deserialize_dns_answer(offset, response);

    outsize = static_cast<size_t>(offset);
}

int main()
{
    std::cout << std::unitbuf;
    std::cerr << std::unitbuf;
    setbuf(stdout, NULL);

    std::cout << "Logs from your program will appear here!" << std::endl;

    int udpSocket;
    struct sockaddr_in clientAddress;

    udpSocket = socket(AF_INET, SOCK_DGRAM, 0);
    if (udpSocket == -1)
    {
        std::cerr << "Socket creation failed: " << strerror(errno) << "..." << std::endl;
        return 1;
    }

    int reuse = 1;
    if (setsockopt(udpSocket, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse)) < 0)
    {
        std::cerr << "SO_REUSEPORT failed: " << strerror(errno) << std::endl;
        return 1;
    }

    sockaddr_in serv_addr;
    std::memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(2053);
    serv_addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(udpSocket, reinterpret_cast<struct sockaddr *>(&serv_addr), sizeof(serv_addr)) != 0)
    {
        std::cerr << "Bind failed: " << strerror(errno) << std::endl;
        close(udpSocket);
        return 1;
    }

    int bytesRead;
    char buffer[512];
    socklen_t clientAddrLen = sizeof(clientAddress);

    while (true)
    {
        bytesRead = recvfrom(udpSocket, buffer, sizeof(buffer), 0, reinterpret_cast<struct sockaddr *>(&clientAddress), &clientAddrLen);
        if (bytesRead == -1)
        {
            perror("Error receiving data");
            break;
        }
        std::cout << "Received " << bytesRead << " bytes from client." << std::endl;

        unsigned char *response = new unsigned char[1024];
        size_t response_size = 0;
        deserialize_dns_message(buffer, response, response_size);

        // send using the socklen_t we got from recvfrom
        if (sendto(udpSocket, response, response_size, 0, reinterpret_cast<struct sockaddr *>(&clientAddress), clientAddrLen) == -1)
        {
            perror("Failed to send response");
        }
        delete[] response;
    }

    close(udpSocket);
    return 0;
}
