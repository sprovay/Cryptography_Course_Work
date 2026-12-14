namespace CryptCourse.Crypto;

public enum CipherAlgorithm : byte
{
    Rc5 = 1,
    Serpent = 2
}

public enum BlockMode : byte
{
    Ecb = 1,
    Cbc = 2,
    Pcbc = 3,
    Cfb = 4,
    Ofb = 5,
    Ctr = 6,
    RandomDelta = 7
}

public enum PaddingScheme : byte
{
    Zeros = 1,
    AnsiX923 = 2,
    Pkcs7 = 3,
    Iso10126 = 4
}

public readonly record struct FileCipherOptions(CipherAlgorithm Algorithm, BlockMode Mode, PaddingScheme Padding);
