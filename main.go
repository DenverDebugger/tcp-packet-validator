package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"os"
)

func parseTcpAddr(path string) [][]byte {
	addr, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}

	addresses := bytes.Fields(addr)

	//addresses in raw bytes.
	src := convToBytes(addresses[0])
	dest := convToBytes(addresses[1])

	tcpAddrs := [][]byte{src, dest}
	return tcpAddrs
}

func convToBytes(ipAddresses []byte) []byte {
	src := bytes.Split(ipAddresses, []byte("."))
	var result []byte

	for _, addr := range src {
		var num int

		for _, digit := range addr {
			num = num*10 + int(digit-'0')
		}
		result = append(result, byte(num))
	}

	return result
}

func parseTcpData(path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	tcpLen := len(data)

	// {highestByte, lowestByte}
	tcpLenBytes := []byte{byte(tcpLen >> 8), byte(tcpLen)}
	return tcpLenBytes
}

// format src+dest+zero+PTCL (just 6)+tcpLen = 12 bytes total
func genPseudoHeader(addresses [][]byte, tcpLenBytes []byte) []byte {
	header := make([]byte, 0, 12)

	header = append(header, addresses[0]...)
	header = append(header, addresses[1]...)
	header = append(header, byte(0))
	header = append(header, byte(6))
	header = append(header, tcpLenBytes...)
	return header
}

func parseChecksum(path string) (uint16, []byte) {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}

	// turns it from []byte to uint16. stdlib does this via binary.BigEndian.Uint16()
	checkSum := (uint16(data[16]) << 8) | uint16(data[17])
	tmpZeroChecksum := data
	tmpZeroChecksum[16] = 0
	tmpZeroChecksum[17] = 0

	// ensure even length data.
	if len(tmpZeroChecksum)%2 != 0 {
		tmpZeroChecksum = append(tmpZeroChecksum, 0)
	}

	return checkSum, tmpZeroChecksum
}

func verifyChecksum(pseudoHeader []byte, OrigChecksum uint16, tmpZeroChecksum []byte) bool {
	checkSum := append(pseudoHeader, tmpZeroChecksum...)

	var total uint32
	for i := 0; i < len(checkSum); i += 2 {
		word := binary.BigEndian.Uint16(checkSum[i : i+2])
		total += uint32(word)

		// keep rightmost 16 bits, take any leftovers from leftmost 16 bits and add it back
		total = (total & 0xffff) + (total >> 16)
	}
	return OrigChecksum == ^uint16(total)
}

func main() {
	inputTxtFiles := []string{
		"tcp_addrs_0.txt",
		"tcp_addrs_1.txt",
		"tcp_addrs_2.txt",
		"tcp_addrs_3.txt",
		"tcp_addrs_4.txt",
		"tcp_addrs_5.txt",
		"tcp_addrs_6.txt",
		"tcp_addrs_7.txt",
		"tcp_addrs_8.txt",
		"tcp_addrs_9.txt",
	}

	inputDataFiles := []string{
		"tcp_data_0.dat",
		"tcp_data_1.dat",
		"tcp_data_2.dat",
		"tcp_data_3.dat",
		"tcp_data_4.dat",
		"tcp_data_5.dat",
		"tcp_data_6.dat",
		"tcp_data_7.dat",
		"tcp_data_8.dat",
		"tcp_data_9.dat",
	}

	for i := 0; i < len(inputTxtFiles); i++ {
		addrs := parseTcpAddr(inputTxtFiles[i])
		data := parseTcpData(inputDataFiles[i])
		pseudoHeader := genPseudoHeader(addrs, data)
		origCheckSum, tmpZeroChecksum := parseChecksum(inputDataFiles[i])
		check := verifyChecksum(pseudoHeader, origCheckSum, tmpZeroChecksum)

		if check {
			fmt.Println("PASS")
		} else {
			fmt.Println("FAIL")
		}
	}
}
