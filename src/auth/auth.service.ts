import {
  ConflictException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { verify } from 'argon2';
import { CreateUserDto } from 'src/user/dto/create-user.dto';
import { UserService } from 'src/user/user.service';

@Injectable()
export class AuthService {
  constructor(private readonly userService: UserService) {}

  async registerUser(createUserDto: CreateUserDto) {
    const userExists = await this.userService.findUserByEmail(
      createUserDto.email,
    );

    if (userExists)
      throw new ConflictException('User already exists with this email');

    return this.userService.create(createUserDto);
  }

  async validateLocalUser(email: string, password: string) {
    const user = await this.userService.findUserByEmail(email);
    if (!user) throw new UnauthorizedException('user not found');

    const isPasswordMatch = verify(user.password, password);

    if (!isPasswordMatch)
      throw new UnauthorizedException('Invalid credentials');

    return user;
  }

  async loginUser(createUserDto: CreateUserDto) {
    const user = await this.userService.findUserByEmail(createUserDto.email);

    if (!user)
      throw new ConflictException('invalid credentials, user not found');

    // Here you would typically compare the password using a hashing function
    // For simplicity, we are not implementing password comparison in this example

    return { message: 'Login successful', user };
  }
}
