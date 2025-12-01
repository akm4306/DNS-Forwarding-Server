#include <iostream>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>

uint16_t* create_dns_header(uint16_t id, bool qr, uint8_t opcode, bool aa,
                                 bool tc, bool rd, bool ra, uint8_t z,
                                 uint8_t rcode, uint16_t qdcount,
                                 uint16_t ancount, uint16_t nscount,
                                 uint16_t arcount) {
    uint16_t *header = new uint16_t[6];
    header[0] = htons(id);
    header[1] = htons((qr << 15) | (opcode << 11) | (aa << 10) |
                     (tc << 9) | (rd << 8) | (ra << 7) |
                     (z << 4) | rcode);
    header[2] = htons(qdcount);
    header[3] = htons(ancount);
    header[4] = htons(nscount);
    header[5] = htons(arcount);
    return header;
}

unsigned char* build_question_section(const std::string &domain, uint16_t qtype, uint16_t qclass, size_t &out_size) {
    size_t domain_len = domain.length();
    size_t question_size = domain_len + 2 + 4; // domain + null byte + qtype + qclass
    unsigned char *question = new unsigned char[question_size];
    size_t pos = 0;

    // Encode domain name
    size_t start = 0;
    size_t end = domain.find('.');
    while (end != std::string::npos) {
        size_t label_len = end - start;
        question[pos++] = static_cast<unsigned char>(label_len);
        std::memcpy(&question[pos], domain.c_str() + start, label_len);
        pos += label_len;
        start = end + 1;
        end = domain.find('.', start);
    }
    // Last label
    size_t label_len = domain_len - start;
    question[pos++] = static_cast<unsigned char>(label_len);
    std::memcpy(&question[pos], domain.c_str() + start, label_len);
    pos += label_len;

    // Null byte to end the domain name
    question[pos++] = 0x00;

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


int main() {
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
   if (udpSocket == -1) {
       std::cerr << "Socket creation failed: " << strerror(errno) << "..." << std::endl;
       return 1;
   }

   // Since the tester restarts your program quite often, setting REUSE_PORT
   // ensures that we don't run into 'Address already in use' errors
   int reuse = 1;
   if (setsockopt(udpSocket, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse)) < 0) {
       std::cerr << "SO_REUSEPORT failed: " << strerror(errno) << std::endl;
       return 1;
   }

   sockaddr_in serv_addr = { .sin_family = AF_INET,
                             .sin_port = htons(2053),
                             .sin_addr = { htonl(INADDR_ANY) },
                           };

   if (bind(udpSocket, reinterpret_cast<struct sockaddr*>(&serv_addr), sizeof(serv_addr)) != 0) {
       std::cerr << "Bind failed: " << strerror(errno) << std::endl;
       return 1;
   }

   int bytesRead;
   char buffer[512];
   socklen_t clientAddrLen = sizeof(clientAddress);

   while (true) {
       // Receive data
       bytesRead = recvfrom(udpSocket, buffer, sizeof(buffer), 0, reinterpret_cast<struct sockaddr*>(&clientAddress), &clientAddrLen);
       if (bytesRead == -1) {
           perror("Error receiving data");
           break;
       }

       buffer[bytesRead] = '\0';
       //Build and send response
       std::cout << "Received " << bytesRead << " bytes: " << buffer << std::endl;
       int question_size;
       unsigned char *question = build_question_section("codecrafters.io", 1, 1, reinterpret_cast<size_t&>(question_size));
       uint16_t *header = create_dns_header(1234, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0);
       unsigned char *response = new unsigned char[12 + question_size];
       std::memcpy(response, header, 12);
       std::memcpy(response + 12, question, static_cast<size_t>(question_size));
       size_t response_size = 12 + question_size;
       // Send response
       if (sendto(udpSocket, response, response_size, 0, reinterpret_cast<struct sockaddr*>(&clientAddress), sizeof(clientAddress)) == -1) {
           perror("Failed to send response");
       }
   }

   close(udpSocket);

    return 0;
}
