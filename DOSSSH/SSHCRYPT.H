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

/* The ref10 arithmetic is public domain; see SSHCRYPT.CPP and ORIGIN.MD
 * for the original authors and adaptations used by DOSSSH. */

#ifndef DOSSSH_SSHCRYPT_H
#define DOSSSH_SSHCRYPT_H

#include <stddef.h>

class SshCurve
{
public:
	static void ScalarMult(unsigned char *result, const unsigned char *scalar,
		const unsigned char *point);
	static bool VerifyEd25519(const unsigned char *publicKey, const unsigned char *signature,
		const unsigned char *message, size_t messageLength);
	static bool SignEd25519(const unsigned char seed[32], const unsigned char publicKey[32],
		const unsigned char *message, size_t messageLength, unsigned char signature[64]);
};

class SshCrypt
{
public:
	static void Zero(void *ptr, size_t count);
	static bool Equal(const unsigned char *a, const unsigned char *b, size_t count);
};

class SSHCRYPT_AES
{
public:
	void Init(const unsigned char key[16], const unsigned char iv[16]);
	void Xor(unsigned char *bytes, size_t length);

private:
	void EncryptBlock(unsigned char bytes[16]) const;
	static void Expand(unsigned char round[176], const unsigned char key[16]);

	unsigned char _round[176];
	unsigned char _counter[16];
	unsigned char _block[16];
	size_t _used;
};

class SSHCRYPT_RNG
{
public:
	void Init(const unsigned char seed[64]);
	bool Generate(unsigned char *p, size_t len);
	void GeneratePadding(unsigned char *p, size_t len);
	void Clear();
	bool IsInitialized() const { return _initialized; }

private:
	void Update(const unsigned char *seed, size_t length);

	unsigned char _key[32];
	unsigned char _value[32];
	unsigned char _padding[512];
	size_t _paddingUsed;
	bool _initialized;
};

#endif
