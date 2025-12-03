#include <iostream>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>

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
    std::memcpy(header, &net_id, sizeof(net_id));
    std::memcpy(header + 2, &net_flags, sizeof(net_flags));
    std::memcpy(header + 4, &net_qdcount, sizeof(net_qdcount));
    std::memcpy(header + 6, &net_ancount, sizeof(net_ancount));
    std::memcpy(header + 8, &net_nscount, sizeof(net_nscount));
    std::memcpy(header + 10, &net_arcount, sizeof(net_arcount));
    return header;
}

unsigned char *domain_name_to_dns_format(const std::string &domain_name, size_t &out_size)
{
    size_t pos = 0;
    unsigned char *dns_format = new unsigned char[domain_name.length() + 2];
    size_t start = 0;
    size_t end = domain_name.find('.');
    while (end != std::string::npos)
    {
        size_t label_len = end - start;
        dns_format[pos++] = static_cast<unsigned char>(label_len);
        std::memcpy(&dns_format[pos], domain_name.c_str() + start, label_len);
        pos += label_len;
        start = end + 1;
        end = domain_name.find('.', start);
    }
    size_t label_len = domain_name.length() - start;
    dns_format[pos++] = static_cast<unsigned char>(label_len);
    std::memcpy(&dns_format[pos], domain_name.c_str() + start, label_len);
    pos += label_len;
    dns_format[pos++] = 0x00; // Null byte to end the domain name
    out_size = pos;
    return dns_format;
}

unsigned char *build_answer_section(const std::string &domain_name, uint32_t ttl, const std::string &ip_address, size_t &out_size)
{
    unsigned char *domain_encoded = domain_name_to_dns_format(domain_name, out_size);
    size_t pos = 0;
    pos += out_size;
    unsigned char *answer = new unsigned char[domain_name.length() + 2 + 10 + 4]; // domain + type + class + ttl + rdlength + rdata
    std::memcpy(&answer[0], domain_encoded, out_size);
    // Type (A record)
    uint16_t type = htons(1);
    std::memcpy(&answer[pos], &type, sizeof(type));
    pos += sizeof(type);

    // Class (IN)
    uint16_t qclass = htons(1);
    std::memcpy(&answer[pos], &qclass, sizeof(qclass));
    pos += sizeof(qclass);

    // TTL
    uint32_t net_ttl = htonl(ttl);
    std::memcpy(&answer[pos], &net_ttl, sizeof(net_ttl));
    pos += sizeof(net_ttl);

    // RDLENGTH
    uint16_t rdlength = htons(4); // IPv4 address length
    std::memcpy(&answer[pos], &rdlength, sizeof(rdlength));
    pos += sizeof(rdlength);

    // RDATA (IPv4 address)
    unsigned int byte1, byte2, byte3, byte4;
    sscanf(ip_address.c_str(), "%u.%u.%u.%u", &byte1, &byte2, &byte3, &byte4);
    answer[pos++] = static_cast<unsigned char>(byte1);
    answer[pos++] = static_cast<unsigned char>(byte2);
    answer[pos++] = static_cast<unsigned char>(byte3);
    answer[pos++] = static_cast<unsigned char>(byte4);

    out_size = pos;
    return answer;
}

unsigned char *build_question_section(const std::string &domain, uint16_t qtype, uint16_t qclass, size_t &out_size)
{
    size_t domain_size;
    unsigned char *domain_encoded = domain_name_to_dns_format(domain, domain_size);
    size_t question_size = domain_size + 4; // QTYPE (2 bytes)
    unsigned char *question = new unsigned char[question_size];
    size_t pos = 0;
    // Copy domain name
    std::memcpy(&question[pos], domain_encoded, domain_size);
    pos += domain_size;
    // QTYPE
    uint16_t net_qtype = htons(qtype);
    std::memcpy(&question[pos], &net_qtype, sizeof(net_qtype));
    pos += sizeof(net_qtype);

    // QCLASS
    uint16_t net_qclass = htons(qclass);
    std::memcpy(&question[pos], &net_qclass, sizeof(net_qclass));
    pos += sizeof(net_qclass);

    out_size = question_size;
    return question;
}

int main()
{
    // Flush after every std::cout / std::cerr
    std::cout << std::unitbuf;
    std::cerr << std::unitbuf;

    // Disable output buffering
    setbuf(stdout, NULL);

    // You can use print statements as follows for debugging, they'll be visible when running tests.
    std::cout << "Logs from your program will appear here!" << std::endl;

    // TODO: Uncomment the code below to pass the first stage
    int udpSocket;
    struct sockaddr_in clientAddress;

    udpSocket = socket(AF_INET, SOCK_DGRAM, 0);
    if (udpSocket == -1)
    {
        std::cerr << "Socket creation failed: " << strerror(errno) << "..." << std::endl;
        return 1;
    }

    // Since the tester restarts your program quite often, setting REUSE_PORT
    // ensures that we don't run into 'Address already in use' errors
    int reuse = 1;
    if (setsockopt(udpSocket, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse)) < 0)
    {
        std::cerr << "SO_REUSEPORT failed: " << strerror(errno) << std::endl;
        return 1;
    }

    sockaddr_in serv_addr = {
        .sin_family = AF_INET,
        .sin_port = htons(2053),
        .sin_addr = {htonl(INADDR_ANY)},
    };

    if (bind(udpSocket, reinterpret_cast<struct sockaddr *>(&serv_addr), sizeof(serv_addr)) != 0)
    {
        std::cerr << "Bind failed: " << strerror(errno) << std::endl;
        return 1;
    }

    int bytesRead;
    char buffer[512];
    socklen_t clientAddrLen = sizeof(clientAddress);

    while (true)
    {
        // Receive data
        bytesRead = recvfrom(udpSocket, buffer, sizeof(buffer), 0, reinterpret_cast<struct sockaddr *>(&clientAddress), &clientAddrLen);
        if (bytesRead == -1)
        {
            perror("Error receiving data");
            break;
        }
        uint16_t qid_net;
        std::memcpy(&qid_net, buffer, 2);
        uint16_t qid = ntohs(qid_net);
        uint16_t flags_net;
        std::memcpy(&flags_net, buffer + 2, 2);
        uint16_t flags = ntohs(flags_net);
        // Find opcode
        uint8_t opcode = (flags >> 11) & 0x0F;
        // Find rd flag
        bool rd = (flags >> 8) & 0x01;

        buffer[bytesRead] = '\0';
        // Build and send response
        std::cout << "Received " << bytesRead << " bytes: " << buffer << std::endl;
        size_t question_size, answer_size;
        unsigned char *question = build_question_section("codecrafters.io", 1, 1, question_size);
        unsigned char *header = create_dns_header(qid, 1, opcode, 0, 0, rd, 0, 0, uint8_t(4 * (opcode != 0)), 1, 1, 0, 0);
        unsigned char *answer = build_answer_section("codecrafters.io", 300, "8.8.8.8", answer_size);
        std::cout << "Ans" << opcode << std::endl;
        unsigned char *response = new unsigned char[12 + question_size + answer_size];
        std::memcpy(response, header, 12);
        std::memcpy(response + 12, question, question_size);
        std::memcpy(response + 12 + question_size, answer, answer_size);
        size_t response_size = 12 + question_size + answer_size;
        // Send response
        if (sendto(udpSocket, response, response_size, 0, reinterpret_cast<struct sockaddr *>(&clientAddress), sizeof(clientAddress)) == -1)
        {
            perror("Failed to send response");
        }
    }

    close(udpSocket);

    return 0;
}
