/*
	DOSSSH - SSHv2 client for MS-DOS (16-bit real mode).
	Copyright (C) 2026 Konstantin Bortnikov

	This file is part of DOSSSH.

	DOSSSH is free software: you can redistribute it and/or modify
	it under the terms of the GNU General Public License as published by
	the Free Software Foundation, either version 3 of the License, or
	(at your option) any later version.

	DOSSSH is distributed in the hope that it will be useful,
	but WITHOUT ANY WARRANTY; without even the implied warranty of
	MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
	GNU General Public License for more details.

	You should have received a copy of the GNU General Public License
	along with DOSSSH. If not, see <https://www.gnu.org/licenses/>.
*/

#ifndef DOSSSH_CLIENT_CONFIG_H
#define DOSSSH_CLIENT_CONFIG_H

#include <stddef.h>
#include <stdio.h>

#define SSH_DEFAULT_PORT (22)

class SshData
{
public:
	static bool Select(unsigned char launchedDrive);
	static unsigned char Drive();
	static bool LoadSeed(unsigned char seed[64], bool &present);
	static bool RotateSeed(const unsigned char seed[64]);
	static bool KnownHost(const char *host, unsigned int port, const unsigned char *key,
		size_t keySize, const unsigned char digest[32]);

private:
	static bool DriveExists(int drive);
	static int ReadLine(FILE *file, char *line, size_t capacity);
	static int HexDigit(char ch);
	static bool ReadSeed(const char *line, unsigned char seed[64]);
	static bool WriteSeed(FILE *file, const unsigned char seed[64]);
	static int Base64Digit(char ch);
	static bool KeyValid(const unsigned char *key);
	static bool ReadKey(const char *text, unsigned char key[51]);
	static void WriteBase64(const unsigned char key[51], char text[69]);
	static bool HostName(char output[144], const char *host, unsigned int port);
	static bool StoredName(const char *name, size_t length);
	static bool ReadHost(char *line, unsigned char key[51]);
	static bool WriteHost(FILE *file, const char *host, const unsigned char key[51]);
	static bool Verify(const char *path, unsigned char seed[64], const char *lookup,
		const unsigned char *expectedKey, int *match, int *count,
		unsigned char savedKey[51] = NULL);
	static bool Recover();
	static bool Commit(const unsigned char newSeed[64], const char *newHost,
		const unsigned char *newKey, bool replaceHost);
};

#endif
